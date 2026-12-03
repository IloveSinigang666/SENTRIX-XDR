package agent

import "testing"

// The exited-parent memory must stay bounded, keep the newest image per pid
// (PID reuse) and be consulted only when the live table has no entry.
func TestRememberParents(t *testing.T) {
	var tr ProcTracker
	tr.rememberParents(map[uint32]string{1: "a.exe", 2: "b.exe"})
	tr.rememberParents(map[uint32]string{2: "b2.exe", 3: "c.exe"}) // 2 reused
	if tr.memory[2] != "b2.exe" {
		t.Errorf("memory[2] = %q, want newest image b2.exe (PID reuse)", tr.memory[2])
	}
	if len(tr.memory) != 3 || len(tr.memOrder) != 3 {
		t.Fatalf("memory = %v, order = %v", tr.memory, tr.memOrder)
	}

	// Eviction: push past the bound; oldest entries (1) drop first.
	for i := 0; i < maxParentMemory; i++ {
		tr.rememberParents(map[uint32]string{uint32(100 + i): "x.exe"})
	}
	if len(tr.memory) > maxParentMemory {
		t.Errorf("memory grew to %d, bound is %d", len(tr.memory), maxParentMemory)
	}
	if _, ok := tr.memory[1]; ok {
		t.Error("oldest entry (pid 1) should have been evicted")
	}
	if _, ok := tr.memory[3]; ok {
		t.Error("early entry (pid 3) should have been evicted")
	}
	if _, ok := tr.memory[uint32(100+maxParentMemory-1)]; !ok {
		t.Error("newest entry should still be resident")
	}
}
