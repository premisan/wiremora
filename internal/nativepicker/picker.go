package nativepicker

import (
	"context"
	"sync"
)

type pickRequest struct {
	prompt string
	reply  chan pickReply
}

type pickReply struct {
	path      string
	cancelled bool
	supported bool
	err       error
}

var (
	reqCh   = make(chan pickRequest, 1)
	stateMu sync.RWMutex
	active  bool
	busy    bool
)

// RunMainLoop services native OS file dialog requests on the process main thread
// until stop is closed. Call this from main() after locking the OS thread.
func RunMainLoop(stop <-chan struct{}) {
	if !nativeSupported() {
		<-stop
		return
	}

	nativeInit()

	stateMu.Lock()
	active = true
	stateMu.Unlock()
	defer func() {
		stateMu.Lock()
		active = false
		stateMu.Unlock()
	}()

	for {
		select {
		case <-stop:
			return
		case req := <-reqCh:
			path, cancelled, err := nativePickFile(req.prompt)
			req.reply <- pickReply{
				path:      path,
				cancelled: cancelled,
				supported: true,
				err:       err,
			}
		}
	}
}

// Active reports whether the in-process native OS picker loop is running.
func Active() bool {
	stateMu.RLock()
	ok := active
	stateMu.RUnlock()
	return ok
}

// PickFile opens the in-process native OS file dialog if active.
// Returns handled=false if no native main-thread picker is active (caller may fall back).
func PickFile(ctx context.Context, prompt string) (path string, cancelled bool, handled bool, err error) {
	stateMu.Lock()
	if !active {
		stateMu.Unlock()
		return "", false, false, nil
	}
	if busy {
		stateMu.Unlock()
		return "", true, true, nil
	}
	busy = true
	stateMu.Unlock()

	defer func() {
		stateMu.Lock()
		busy = false
		stateMu.Unlock()
	}()

	replyCh := make(chan pickReply, 1)
	select {
	case reqCh <- pickRequest{prompt: prompt, reply: replyCh}:
	case <-ctx.Done():
		return "", true, true, ctx.Err()
	}

	select {
	case rep := <-replyCh:
		return rep.path, rep.cancelled, true, rep.err
	case <-ctx.Done():
		return "", true, true, ctx.Err()
	}
}
