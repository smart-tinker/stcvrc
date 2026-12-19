package openvpn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/metacubex/tls"
)

func TestCompareInitialHandshakeRetriesDeferredPush(t *testing.T) {
	for _, name := range []string{"silent", "auth-pending", "continuation"} {
		t.Run(name, func(t *testing.T) {
			clientIO, serverIO := newMemoryPacketPair()
			certificate, caPEM := compareTestTLSServerCertificate(t)
			client, err := NewClient(&ClientConfig{
				Proto: ProtoUDP, CA: caPEM, Cipher: CipherAES128GCM,
				Auth: AuthSHA256, RemoteHost: "server", RemotePort: 1194,
			}, clientIO)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			result := make(chan error, 1)
			go func() {
				_, err := client.Handshake(ctx)
				result <- err
			}()

			raw, err := serverIO.ReadPacket(ctx)
			if err != nil {
				t.Fatal(err)
			}
			reset, _, _, err := DecodeControlPacket(nil, raw)
			if err != nil {
				t.Fatal(err)
			}
			var serverID SessionID
			copy(serverID[:], "server01")
			control := NewControlChannel(serverIO, nil, serverID)
			control.SetRemoteSessionID(reset.LocalSession)
			control.MarkReceived(reset.MessageID)
			control.QueueAck(reset.MessageID)
			if _, err := control.Send(ctx, PControlHardResetServerV2, nil); err != nil {
				t.Fatal(err)
			}

			conn := NewControlConn(control)
			defer conn.Close()
			server := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{certificate}})
			if err := server.HandshakeContext(ctx); err != nil {
				t.Fatal(err)
			}
			_ = server.SetDeadline(time.Now().Add(3500 * time.Millisecond))
			if err := compareReadClientKeyMethod(server); err != nil {
				t.Fatal(err)
			}
			if _, err := server.Write(compareMarshalServerKeyMethod(t)); err != nil {
				t.Fatal(err)
			}
			readRequest := func() error {
				t.Helper()
				request := make([]byte, len(PushRequest)+1)
				if _, err := io.ReadFull(server, request); err != nil {
					return err
				}
				if string(request) != PushRequest+"\x00" {
					return errors.New("unexpected application PUSH_REQUEST bytes")
				}
				return nil
			}
			if err := readRequest(); err != nil {
				t.Fatalf("waiting for initial application PUSH_REQUEST: %v", err)
			}
			if name == "auth-pending" {
				if _, err := server.Write([]byte("AUTH_PENDING,timeout 30\x00")); err != nil {
					t.Fatal(err)
				}
			}
			if name == "continuation" {
				if _, err := server.Write([]byte("PUSH_REPLY,push-continuation 2\x00")); err != nil {
					t.Fatal(err)
				}
				_ = server.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
				n, err := server.Read(make([]byte, 128))
				var timeout net.Error
				if n != 0 || !errors.As(err, &timeout) || !timeout.Timeout() {
					t.Errorf("OPENVPN_COMPARE_BEHAVIOR_FAIL case=continuation: request continued after first PUSH_REPLY segment: bytes=%d error=%v", n, err)
				}
			} else {
				started := time.Now()
				if err := readRequest(); err != nil {
					t.Errorf("OPENVPN_COMPARE_BEHAVIOR_FAIL case=%s: deferred PUSH_REQUEST was not retried: %v", name, err)
					return
				}
				if time.Since(started) < 700*time.Millisecond {
					t.Errorf("OPENVPN_COMPARE_BEHAVIOR_FAIL case=%s: PUSH_REQUEST retry was not bounded: %s", name, time.Since(started))
				}
			}
			if _, err := server.Write([]byte("PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,cipher AES-128-GCM,push-continuation 1\x00")); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-result:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}

			client.control.mu.Lock()
			readDeadline, writeDeadline := client.control.readDeadline, client.control.writeDeadline
			client.control.mu.Unlock()
			if !readDeadline.IsZero() || !writeDeadline.IsZero() {
				t.Fatal("temporary push deadlines survived completed handshake")
			}
		})
	}
}

func compareTestTLSServerCertificate(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mihomo-openvpn-test"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, certPEM
}

func compareMarshalServerKeyMethod(t *testing.T) []byte {
	t.Helper()
	var random1, random2 [keySourceRandomSize]byte
	if _, err := rand.Read(random1[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(random2[:]); err != nil {
		t.Fatal(err)
	}
	out := binary.BigEndian.AppendUint32(nil, 0)
	out = append(out, KeyMethod2)
	out = append(out, random1[:]...)
	out = append(out, random2[:]...)
	out = appendOpenVPNString(out, "V4,dev-type tun,link-mtu 1550,tun-mtu 1500,proto UDPv4,cipher AES-128-GCM,auth SHA256,keysize 128,key-method 2,tls-client")
	out = appendOpenVPNString(out, "")
	out = appendOpenVPNString(out, "")
	out = appendOpenVPNString(out, "")
	return out
}

func compareClientKeyMethodComplete(packet []byte) bool {
	const fixed = 4 + 1 + keySourcePreMasterSize + keySourceRandomSize*2
	if len(packet) < fixed {
		return false
	}
	offset := fixed
	for i := 0; i < 4; i++ {
		if offset+2 > len(packet) {
			return false
		}
		size := int(binary.BigEndian.Uint16(packet[offset : offset+2]))
		if offset+2+size > len(packet) {
			return false
		}
		offset += 2 + size
	}
	return true
}

func compareReadClientKeyMethod(conn net.Conn) error {
	packet := make([]byte, 0, 1024)
	chunk := make([]byte, 1024)
	for !compareClientKeyMethodComplete(packet) {
		n, err := conn.Read(chunk)
		if n > 0 {
			packet = append(packet, chunk[:n]...)
		}
		if !compareClientKeyMethodComplete(packet) && err != nil {
			return err
		}
	}
	return nil
}
