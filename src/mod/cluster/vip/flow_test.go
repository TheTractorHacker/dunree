package vip

import "testing"

func ok(label string) FlowNode {
	return FlowNode{Label: label, Installed: true, SettingsMatch: true, Reachable: true}
}
func none(label string) FlowNode { return FlowNode{Label: label, Reachable: true} }

func two(self, other FlowNode) FlowInput {
	return FlowInput{SharedExists: true, Enabled: true, SelfIdx: 0, Editable: true, Nodes: []FlowNode{self, other}, KeepalivedUp: self.Installed}
}

func TestFlowStateTable(t *testing.T) {
	stoppedSelf := ok("a")
	stoppedSelf.Stopped = true
	oldOther := ok("b")
	oldOther.SettingsMatch = false
	oldSelf := ok("a")
	oldSelf.SettingsMatch = false
	unreachable := FlowNode{Label: "b"}
	cases := []struct {
		name          string
		in            FlowInput
		state         string
		primary       string
		cancel, over  bool
		turnOff       bool
		peerUnknown   bool
		stepStatus    map[string]string
		overHidden    bool
		hereTurnedOff bool
	}{
		{name: "nothing", in: FlowInput{SelfIdx: -1, Editable: true}, state: FlowNotSetUp, primary: ActionStart},
		{name: "drafting", in: FlowInput{Drafting: true, SelfIdx: -1}, state: FlowDrafting, primary: ActionSave, cancel: true,
			stepStatus: map[string]string{StepSettings: "current", StepThis: "todo"}},
		{name: "first pending", in: two(none("a"), none("b")), state: FlowFirstPending, primary: ActionCopyThis, cancel: true,
			stepStatus: map[string]string{StepSettings: "done", StepThis: "current", StepOther: "todo"}},
		{name: "first pending follower cannot cancel", in: func() FlowInput { i := two(none("a"), none("b")); i.Editable = false; return i }(), state: FlowFirstPending, primary: ActionCopyThis, overHidden: true},
		{name: "other done, this pending hides steps 1-3", in: two(none("a"), ok("b")), state: FlowOtherDoneThis, primary: ActionCopyThis, over: true,
			stepStatus: map[string]string{StepSettings: "hidden", StepThis: "current", StepOther: "hidden"}},
		{name: "peer unreachable falls back to first pending", in: two(none("a"), unreachable), state: FlowFirstPending, primary: ActionCopyThis, cancel: true, peerUnknown: true},
		{name: "this done, other pending", in: two(ok("a"), none("b")), state: FlowThisDoneOther, primary: ActionCopyOther, over: true, turnOff: true,
			stepStatus: map[string]string{StepThis: "done", StepOther: "current"}},
		{name: "this done, other unreachable", in: two(ok("a"), unreachable), state: FlowThisDoneOther, primary: ActionCopyOther, over: true, turnOff: true, peerUnknown: true},
		{name: "both done", in: two(ok("a"), ok("b")), state: FlowBothDone, primary: ActionTest, over: true, turnOff: true,
			stepStatus: map[string]string{StepTest: "current", StepRouter: "todo"}},
		{name: "mismatch other", in: two(ok("a"), oldOther), state: FlowMismatch, primary: ActionUpdateOther, over: true, turnOff: true,
			stepStatus: map[string]string{StepOther: "current", StepThis: "done"}},
		{name: "mismatch this", in: two(oldSelf, ok("b")), state: FlowMismatch, primary: ActionUpdateThis, over: true, turnOff: true},
		{name: "this turned off", in: func() FlowInput { i := two(stoppedSelf, ok("b")); i.KeepalivedUp = false; return i }(), state: FlowOtherDoneThis, primary: ActionCopyThis, over: true, turnOff: true, hereTurnedOff: true},
		{name: "switched off keeps settings", in: func() FlowInput { i := two(ok("a"), ok("b")); i.Enabled = false; return i }(), state: FlowOff, primary: ActionSwitchOn, over: true, turnOff: true},
		{name: "elsewhere", in: FlowInput{MarkerHere: true, SelfIdx: -1, KeepalivedUp: true, Editable: true}, state: FlowElsewhere, primary: ActionLinkCluster, over: true, turnOff: true},
		{name: "settings but this server is no member", in: FlowInput{SharedExists: true, Enabled: true, SelfIdx: -1, Editable: true, Nodes: []FlowNode{none("a"), none("b")}}, state: FlowFirstPending, primary: ActionCopyThis, cancel: true, peerUnknown: false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := FlowState(c.in)
			if f.State != c.state {
				t.Fatalf("state %s, want %s", f.State, c.state)
			}
			if c.primary != "" && (f.Primary == nil || f.Primary.Action != c.primary) {
				t.Errorf("primary %+v, want %s", f.Primary, c.primary)
			}
			if f.CanCancel != c.cancel {
				t.Errorf("canCancel %v", f.CanCancel)
			}
			if f.CanStartOver != c.over {
				t.Errorf("canStartOver %v", f.CanStartOver)
			}
			if f.CanTurnOffHere != c.turnOff {
				t.Errorf("canTurnOffHere %v", f.CanTurnOffHere)
			}
			if f.PeerUnknown != c.peerUnknown {
				t.Errorf("peerUnknown %v", f.PeerUnknown)
			}
			if f.StartOverHidden != c.overHidden {
				t.Errorf("startOverHidden %v", f.StartOverHidden)
			}
			if f.HereTurnedOff != c.hereTurnedOff {
				t.Errorf("hereTurnedOff %v", f.HereTurnedOff)
			}
			got := map[string]string{}
			for _, s := range f.Steps {
				got[s.ID] = s.Status
			}
			for k, v := range c.stepStatus {
				if got[k] != v {
					t.Errorf("step %s is %s, want %s", k, got[k], v)
				}
			}
			if len(f.Steps) != 5 {
				t.Errorf("%d steps", len(f.Steps))
			}
		})
	}
}

// Cancel is never offered once any server runs the installer's files.
func TestFlowCancelNeverWhenInstalled(t *testing.T) {
	in := two(none("a"), ok("b"))
	in.Nodes[0] = none("a")
	f := FlowState(in)
	if f.CanCancel {
		t.Fatal("cancel offered while the other server is installed")
	}
	in = two(none("a"), none("b"))
	in.MarkerHere = true
	if FlowState(in).CanCancel {
		t.Fatal("cancel offered while this server has a marker")
	}
}
