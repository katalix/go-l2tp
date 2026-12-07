package main

import (
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-kit/kit/log"
	"github.com/katalix/go-l2tp/config"
	"github.com/katalix/go-l2tp/l2tp"
)

func TestConfigParser(t *testing.T) {
	pppdArgsPath := "/tmp/test.pppd.args"
	pppdArgs := "noauth 10.42.0.1:10.42.0.2"

	f, err := os.Create(pppdArgsPath)
	if err != nil {
		t.Fatalf("os.Create(%v): %v", pppdArgsPath, err)
	}

	_, err = f.WriteString(pppdArgs)
	if err != nil {
		t.Fatalf("f.WriteString(%v): %v", pppdArgs, err)
	}

	err = f.Close()
	if err != nil {
		t.Fatalf("f.Close(): %v", err)
	}

	cases := []struct {
		name       string
		in         string
		expectFail bool
		out        *kl2tpdConfig
	}{
		{
			name: "pppdargs0",
			in: fmt.Sprintf(`[tunnel.t1]
				 peer = "127.0.0.1:9000"
				 version = "l2tpv2"
				 encap = "udp"

				 [tunnel.t1.session.s1]
				 pseudowire = "ppp"
				 pppd_args = "%s"`, pppdArgsPath),
			out: &kl2tpdConfig{
				pppArgs: map[string]map[string]*sessionPPPArgs{
					"t1": map[string]*sessionPPPArgs{
						"s1": &sessionPPPArgs{
							pppdArgs: strings.Split(pppdArgs, " "),
						},
					},
				},
			},
		},
		{
			name: "pppac0",
			in: `[tunnel.t1]
				 peer = "127.0.0.1:9000"
				 version = "l2tpv2"
				 encap = "udp"

				 [tunnel.t1.session.s1]
				 pseudowire = "ppp"
				 `,
			out: &kl2tpdConfig{
				pppArgs: map[string]map[string]*sessionPPPArgs{},
			},
		},
	}
	for _, c := range cases {
		cfg := newKl2tpdConfig()
		_, err := config.LoadStringWithCustomParser(c.in, cfg)
		if err != nil {
			t.Fatalf("LoadStringWithCustomParser: %v", err)
		}
		if !reflect.DeepEqual(cfg, c.out) {
			t.Fatalf("expect %v, got %v", c.out, cfg)
		}
	}

	os.Remove(pppdArgsPath)
}

type stubSession struct {
	closed int32
}

func (s *stubSession) Close() {
	atomic.AddInt32(&s.closed, 1)
}

type stubPseudowire struct {
	session l2tp.Session
	closed  int32
}

func (p *stubPseudowire) close() {
	atomic.AddInt32(&p.closed, 1)
}

func (p *stubPseudowire) getSession() l2tp.Session {
	return p.session
}

func TestHandleEventSessionUpWithoutTunnel(t *testing.T) {
	app := &application{
		logger:    log.NewNopLogger(),
		sessionPW: make(map[string]map[string]pseudowire),
	}
	sess := &stubSession{}

	app.HandleEvent(&l2tp.SessionUpEvent{
		TunnelName:    "t1",
		TunnelConfig:  &l2tp.TunnelConfig{},
		SessionName:   "s1",
		Session:       sess,
		SessionConfig: &l2tp.SessionConfig{},
	})
	app.wg.Wait()

	if got := atomic.LoadInt32(&sess.closed); got != 1 {
		t.Fatalf("expected session Close() to be called once, got %d", got)
	}
}

func TestHandleEventConcurrent(t *testing.T) {
	app := &application{
		logger:    log.NewNopLogger(),
		sessionPW: make(map[string]map[string]pseudowire),
	}

	const numSessions = 16
	app.HandleEvent(&l2tp.TunnelUpEvent{TunnelName: "t1"})

	pws := make([]*stubPseudowire, numSessions)
	for i := 0; i < numSessions; i++ {
		name := fmt.Sprintf("s%d", i)
		pws[i] = &stubPseudowire{session: &stubSession{}}
		app.sessionPW["t1"][name] = pws[i]
	}

	var wg sync.WaitGroup
	for i := 0; i < numSessions; i++ {
		i := i
		name := fmt.Sprintf("s%d", i)
		wg.Add(3)
		go func() {
			defer wg.Done()
			app.HandleEvent(&l2tp.TunnelUpEvent{TunnelName: fmt.Sprintf("t-extra-%d", i)})
			app.HandleEvent(&l2tp.TunnelDownEvent{TunnelName: fmt.Sprintf("t-extra-%d", i)})
		}()
		go func() {
			defer wg.Done()
			app.HandleEvent(&l2tp.SessionUpEvent{
				TunnelName:    "t1",
				TunnelConfig:  &l2tp.TunnelConfig{},
				SessionName:   fmt.Sprintf("up-%d", i),
				Session:       &stubSession{},
				SessionConfig: &l2tp.SessionConfig{},
			})
		}()
		go func() {
			defer wg.Done()
			app.HandleEvent(&l2tp.SessionDownEvent{
				TunnelName:    "t1",
				TunnelConfig:  &l2tp.TunnelConfig{},
				SessionName:   name,
				SessionConfig: &l2tp.SessionConfig{},
			})
		}()
	}

	wg.Wait()
	app.HandleEvent(&l2tp.TunnelDownEvent{TunnelName: "t1"})
	app.wg.Wait()

	for i, pw := range pws {
		if got := atomic.LoadInt32(&pw.closed); got != 1 {
			t.Fatalf("session s%d: expected pseudowire close() once, got %d", i, got)
		}
	}
	if _, ok := app.sessionPW["t1"]; ok {
		t.Fatalf("expected tunnel t1 to be removed after TunnelDownEvent")
	}
}
