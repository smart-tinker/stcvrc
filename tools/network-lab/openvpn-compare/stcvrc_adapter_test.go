package openvpn

import "context"

func newCompareTestClient(config *ClientConfig, packetIO *memoryPacketIO) (*Client, error) {
	return NewClient(config, packetIO)
}

func comparePrepareServerControl(ctx context.Context, control *ControlChannel, reset *ControlPacket) error {
	control.SetRemoteSessionID(reset.LocalSession)
	control.mu.Lock()
	control.recvMessage = reset.MessageID + 1
	control.ackPending = appendAck(control.ackPending, reset.MessageID)
	control.mu.Unlock()
	_, err := control.Send(ctx, PControlHardResetServerV2, nil)
	return err
}
