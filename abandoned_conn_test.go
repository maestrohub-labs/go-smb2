package smb2

func newTestConn(t transport) *conn {
	return &conn{t: t, outstandingRequests: newOutstandingRequests(), account: openAccount(8),
		rdone: make(chan struct{}, 1), wdone: make(chan struct{}, 1), write: make(chan *outgoing, 1)}
}
