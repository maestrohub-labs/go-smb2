package smb2

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/maestrohub-labs/go-smb2/internal/smb2"
)

// slowTransport is a socket whose peer reads slowly: Write has been called,
// and takes the bytes only once the test lets it.
type slowTransport struct {
	entered chan struct{}
	release chan struct{}
	frames  chan []byte
}

func (t *slowTransport) Write(p []byte) (int, error) {
	t.entered <- struct{}{}
	<-t.release
	t.frames <- append([]byte(nil), p...)
	return len(p), nil
}
func (t *slowTransport) ReadSize() (int, error)   { return 0, io.EOF }
func (t *slowTransport) Read([]byte) (int, error) { return 0, io.EOF }
func (t *slowTransport) Close() error             { return nil }

func echoRequest() *smb2.EchoRequest {
	r := new(smb2.EchoRequest)
	r.CreditCharge = 1
	return r
}

// A request given up while its bytes are being written must still leave the
// client as itself, and the request after it must wait for its own write.
func TestSend_ARequestGivenUpDuringItsWriteIsNotOverwritten(t *testing.T) {
	tr := &slowTransport{entered: make(chan struct{}, 8), release: make(chan struct{}), frames: make(chan []byte, 8)}
	c := newTestConn(tr)
	go c.runSender()
	defer close(c.wdone)

	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := c.send(ctx, echoRequest()); first <- err }()
	<-tr.entered
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("first: %v", err)
	}

	second := make(chan error, 1)
	go func() {
		td := new(smb2.TreeDisconnectRequest)
		td.CreditCharge = 1
		_, err := c.send(context.Background(), td)
		second <- err
	}()
	// The second request is encoded once it is registered.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		c.outstandingRequests.m.Lock()
		_, ok := c.outstandingRequests.requests[1]
		c.outstandingRequests.m.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the second request was never registered")
		}
	}
	tr.release <- struct{}{} // the first write goes on
	got := smb2.PacketCodec(<-tr.frames)
	if got.Command() != smb2.SMB2_ECHO || got.MessageId() != 0 {
		t.Errorf("the first frame on the wire is command %d message %d, want the ECHO (%d) message 0", got.Command(), got.MessageId(), smb2.SMB2_ECHO)
	}
	<-tr.entered // the second write has begun and is not let go
	select {
	case err := <-second:
		t.Errorf("the second request returned (%v) while its own write was still under way", err)
		tr.release <- struct{}{}
	case <-time.After(200 * time.Millisecond):
		tr.release <- struct{}{}
		if err := <-second; err != nil {
			t.Errorf("second: %v", err)
		}
	}
}
