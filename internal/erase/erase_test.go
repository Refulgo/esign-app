package erase

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestFor(t *testing.T) {
	home := "/Users/u"
	p, err := For(home, home+"/Library/Application Support/Refulgo eSign", home+"/Library/Logs/Refulgo eSign", "com.example.app", "Refulgo eSign", "", "../x")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Domains, []string{"com.example.app", "Refulgo eSign"}) {
		t.Errorf("domains = %q", p.Domains)
	}
	for _, want := range []string{
		home + "/Library/Application Support/Refulgo eSign",
		home + "/Library/Logs/Refulgo eSign",
		home + "/Library/WebKit/com.example.app",
		home + "/Library/Caches/Refulgo eSign",
		home + "/Library/Preferences/com.example.app.plist",
	} {
		if !slices.Contains(p.Paths, want) {
			t.Errorf("missing %s", want)
		}
	}

	for _, bad := range []string{home + "/Library/Logs", "/tmp/x", home + "/Library/Logs/../.."} {
		if _, err := For(home, bad, home+"/Library/Logs/x"); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestAfterWaitsForExit(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "state dir"), filepath.Join(dir, "file")
	os.MkdirAll(filepath.Join(a, "sub"), 0o700)
	os.WriteFile(b, []byte("x"), 0o600)
	keep := filepath.Join(dir, "keep")
	os.WriteFile(keep, []byte("x"), 0o600)

	proc := exec.Command("sleep", "60")
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	if err := After(proc.Process.Pid, Plan{Paths: []string{a, b}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond) // the shell polls while the process runs
	if _, err := os.Stat(a); err != nil {
		t.Fatal("removed before the process exited")
	}
	proc.Process.Kill()
	proc.Wait() // reaped, so the shell sees it gone
	deadline := time.Now().Add(8 * time.Second)
	for {
		_, errA := os.Stat(a)
		_, errB := os.Stat(b)
		if os.IsNotExist(errA) && os.IsNotExist(errB) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not removed after the process exited")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Error("removed a file it was not given")
	}
}
