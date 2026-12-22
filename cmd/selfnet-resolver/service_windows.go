//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows/svc"

	"selfnet/internal/install"
)

// runAsService runs fn under the Windows service manager when started as
// a service. It returns false when started from a console.
func runAsService(fn func()) bool {
	ok, err := svc.IsWindowsService()
	if err != nil || !ok {
		return false
	}
	_ = svc.Run(install.ServiceName, handler{fn})
	return true
}

// endingsFile is where the service keeps the last known endings: next to
// the program, where only administrators can write. Run by hand, the
// resolver keeps none ("").
func endingsFile() string {
	if ok, err := svc.IsWindowsService(); err != nil || !ok {
		return ""
	}
	return install.EndingsFile()
}

type handler struct{ fn func() }

func (h handler) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	go h.fn()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range req {
		switch c.Cmd {
		case svc.Interrogate:
			st <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			st <- svc.Status{State: svc.StopPending}
			os.Exit(0)
		}
	}
	return false, 0
}
