package openvpn

import "context"

func newCompareTestClient(config *ClientConfig, packetIO *memoryPacketIO) (*Client, error) {
	return newTestClient(config, packetIO)
}

func comparePrepareServerControl(ctx context.Context, control *ControlChannel, reset *ControlPacket) error {
	control.SetRemoteSessionID(reset.LocalSession)
	control.MarkReceived(reset.MessageID)
	control.QueueAck(reset.MessageID)
	_, err := control.Send(ctx, PControlHardResetServerV2, nil)
	return err
}
