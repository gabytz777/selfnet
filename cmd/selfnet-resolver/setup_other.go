//go:build !windows

package main

import "fmt"

func defaultCommand() string { return "run" }
func setup()                 { fmt.Println("setup is for Windows; on Linux use: sudo selfnet-resolver install") }
func uninstallGUI(bool)      { setup() }
