package progress

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestBarDisabledOnNonTerminal(t *testing.T) {
	var buf bytes.Buffer
	bar := New(&buf, 100, "Test")
	bar.Add(50)
	bar.Done()
	if buf.Len() != 0 {
		t.Fatalf("expected no output on non-terminal, got %q", buf.String())
	}
}

func TestBarDeterministic(t *testing.T) {
	bar := &Bar{
		w:       &bytes.Buffer{},
		enabled: true,
		total:   100,
		label:   "Test",
	}
	bar.draw()
	output := bar.w.(*bytes.Buffer).String()
	if !strings.Contains(output, "0/100") {
		t.Fatalf("expected 0/100 in output, got %q", output)
	}
	if !strings.Contains(output, "(0%)") {
		t.Fatalf("expected (0%%) in output, got %q", output)
	}

	bar.current = 50
	bar.draw()
	output = bar.w.(*bytes.Buffer).String()
	if !strings.Contains(output, "50/100") {
		t.Fatalf("expected 50/100 in output, got %q", output)
	}
	if !strings.Contains(output, "(50%)") {
		t.Fatalf("expected (50%%) in output, got %q", output)
	}
}

func TestBarIndeterminate(t *testing.T) {
	bar := &Bar{
		w:       &bytes.Buffer{},
		enabled: true,
		total:   0,
		label:   "Test",
	}
	bar.current = 42
	bar.draw()
	output := bar.w.(*bytes.Buffer).String()
	if !strings.Contains(output, "42 entries") {
		t.Fatalf("expected '42 entries' in output, got %q", output)
	}
}

func TestBarIndeterminateFrameDoesNotDependOnCount(t *testing.T) {
	bar := &Bar{
		w:       &bytes.Buffer{},
		enabled: true,
		total:   0,
		label:   "Test",
	}
	bar.current = 9
	bar.draw()
	first := bar.w.(*bytes.Buffer).String()
	bar.current = 18
	bar.draw()
	second := bar.w.(*bytes.Buffer).String()

	if strings.HasSuffix(first, "⠋ 9 entries") && strings.HasSuffix(second, "⠋ 18 entries") {
		t.Fatal("spinner frame repeated when entry count advanced by one full cycle")
	}
}

func TestBarDonePrintsNewline(t *testing.T) {
	bar := &Bar{
		w:       &bytes.Buffer{},
		enabled: true,
		total:   10,
		label:   "Test",
	}
	bar.current = 10
	bar.Done()
	output := bar.w.(*bytes.Buffer).String()
	if !strings.HasSuffix(output, "\n") {
		t.Fatalf("expected output to end with newline, got %q", output)
	}
}

func TestBarAddNoOpWhenDisabled(t *testing.T) {
	var buf bytes.Buffer
	bar := New(&buf, 100, "Test")
	bar.Add(50)
	bar.Done()
	if buf.Len() != 0 {
		t.Fatalf("expected no output when disabled, got %q", buf.String())
	}
}

func TestBarAbortClearsLine(t *testing.T) {
	bar := &Bar{
		w:       &bytes.Buffer{},
		enabled: true,
		total:   100,
		label:   "Test",
	}
	bar.Abort()
	output := bar.w.(*bytes.Buffer).String()
	if !strings.Contains(output, "\r") {
		t.Fatalf("expected carriage return in abort output, got %q", output)
	}
}

func TestEnabledBarRedrawsAndCapsPercentage(t *testing.T) {
	var out bytes.Buffer
	bar := &Bar{w: &out, enabled: true, total: 10, label: "Test"}
	bar.Add(3)
	if !strings.Contains(out.String(), "3/10 (30%)") {
		t.Fatalf("first increment was not shown: %q", out.String())
	}
	bar.Add(8)
	bar.Done()
	if !strings.HasSuffix(out.String(), "11/10 (100%)\n") {
		t.Fatalf("final output did not cap the percentage: %q", out.String())
	}
}

type spinnerOutput chan string

func (out spinnerOutput) Write(p []byte) (int, error) {
	select {
	case out <- string(p):
	default:
	}
	return len(p), nil
}

func TestSpinnerRedrawsAndStops(t *testing.T) {
	out := make(spinnerOutput, 1)
	bar := &Bar{w: out, enabled: true, label: "Waiting", stop: make(chan struct{}), stopped: make(chan struct{})}
	go bar.animate()
	t.Cleanup(bar.Abort)
	select {
	case draw := <-out:
		if !strings.Contains(draw, "Waiting") || !strings.Contains(draw, "0 entries") {
			t.Errorf("unexpected spinner frame: %q", draw)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("spinner did not draw")
	}
	bar.Abort()
	select {
	case <-bar.stopped:
	default:
		t.Fatal("Abort did not stop the spinner")
	}
}
