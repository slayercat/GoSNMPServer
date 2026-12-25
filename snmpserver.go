package GoSNMPServer

import (
	"net"
	"reflect"
	"sync"
	"sync/atomic"

	"github.com/pkg/errors"
)

// The sign bit closes admission. The remaining bits count requests from
// dispatch through the final reply, excluding goroutines waiting for a packet.
const requestsClosing int32 = -1 << 31

var errServerClosing = errors.New("server is shutting down")

type SNMPServer struct {
	wconnStream ISnmpServerListener
	master      MasterAgent
	logger      ILogger

	requestState int32
	drained      chan struct{}
	shutdownOnce sync.Once
}

func NewSNMPServer(master MasterAgent) *SNMPServer {
	ret := &SNMPServer{drained: make(chan struct{})}
	if err := master.ReadyForWork(); err != nil {
		panic(err)
	}
	ret.master = master
	ret.logger = master.Logger
	return ret
}

func (server *SNMPServer) ListenUDP(l3proto, address string) error {
	if server.wconnStream != nil {
		return errors.New("Listened")
	}
	i, err := NewUDPListener(l3proto, address)
	if err != nil {
		return err
	}
	server.logger.Infof("ListenUDP: l3proto=%s, address=%s", l3proto, address)
	i.SetupLogger(server.logger)
	server.wconnStream = i
	return nil
}

func (server *SNMPServer) Address() net.Addr {
	return server.wconnStream.Address()
}

// Shutdown stops admitting requests, waits for active handlers and their replies,
// then closes the listener. A handler initiating shutdown must call it from a
// separate goroutine so that the handler itself can return.
func (server *SNMPServer) Shutdown() {
	server.logger.Infof("Shutdown server")
	if server.wconnStream == nil {
		return
	}
	server.shutdownOnce.Do(func() {
		if atomic.AddInt32(&server.requestState, requestsClosing) != requestsClosing {
			<-server.drained
		}
		server.wconnStream.Shutdown()
	})
}

func (server *SNMPServer) beginRequest() bool {
	for {
		state := atomic.LoadInt32(&server.requestState)
		if state < 0 {
			return false
		}
		if atomic.CompareAndSwapInt32(&server.requestState, state, state+1) {
			return true
		}
	}
}

func (server *SNMPServer) endRequest() {
	if atomic.AddInt32(&server.requestState, -1) == requestsClosing {
		close(server.drained)
	}
}

// ServeForever handles requests until shutdown or a listener failure. Request
// rejections are handled by ServeNextRequest and do not stop the listener.
func (server *SNMPServer) ServeForever() error {
	if server.wconnStream == nil {
		return errors.New("Not Listen")
	}

	for {
		err := server.ServeNextRequest()
		if err != nil {
			if err == errServerClosing ||
				(atomic.LoadInt32(&server.requestState) < 0 && errors.Is(err, net.ErrClosed)) {
				return nil
			}

			server.logger.Errorf("ServeForever: ServeNextRequest error %v [type %v]", err, reflect.TypeOf(err))
			return errors.Wrap(err, "ServeNextRequest")
		}
	}
}

func (server *SNMPServer) ServeNextRequest() (err error) {
	defer func() {
		if err := recover(); err != nil {
			switch err.(type) {
			case error:
				err = errors.Wrap(err.(error), "ServeNextRequest fails with panic")
			default:
				err = errors.Errorf("ServeNextRequest fails with panic. err(type %v)=%v", reflect.TypeOf(err), err)
			}
			server.logger.Errorf("ServeNextRequest error: %+v", err)
			return
		}
	}()
	bytePDU, replyer, err := server.wconnStream.NextSnmp()
	if err != nil {
		return err
	}
	if !server.beginRequest() {
		replyer.Shutdown()
		return errServerClosing
	}
	defer server.endRequest()
	result, err := server.master.ResponseForBuffer(bytePDU)
	if err != nil {
		v := "with"
		if len(result) == 0 {
			v = "without"
		}
		server.logger.Warnf("ResponseForBuffer Error: %v. %s result", err, v)
	}
	if len(result) != 0 {
		if errreply := replyer.ReplyPDU(result); errreply != nil {
			server.logger.Errorf("send SNMP response: %v", errreply)
			replyer.Shutdown()
			return nil
		}
	}
	if err != nil {
		replyer.Shutdown()
	}
	return nil
}
