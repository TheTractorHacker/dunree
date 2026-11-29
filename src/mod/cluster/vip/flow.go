package vip

// The guided floating IP flow as a pure function: which step is current, what
// the one main button is and which exits (cancel, start over, turn off here)
// are offered. The page only renders the answer. Design:
// docs/cluster/vip-plan.md, section "Flow states".

// Flow states. Plain labels are for the page; the ids are the contract.
const (
	FlowNotSetUp       = "not_set_up"
	FlowDrafting       = "drafting"
	FlowFirstPending   = "first_server_pending"
	FlowOtherDoneThis  = "other_done_this_pending"
	FlowThisDoneOther  = "this_done_other_pending"
	FlowBothDone       = "both_done"
	FlowMismatch       = "mismatch"
	FlowElsewhere      = "elsewhere"
	FlowOff            = "off"
	flowStepDone       = "done"
	flowStepCurrent    = "current"
	flowStepTodo       = "todo"
	flowStepHidden     = "hidden"
	ActionStart        = "start"
	ActionSave         = "save"
	ActionCancelDraft  = "cancel_draft"
	ActionCancelSetup  = "cancel_setup"
	ActionCopyThis     = "copy_this"
	ActionCopyOther    = "copy_other"
	ActionTest         = "test"
	ActionUpdateThis   = "update_this"
	ActionUpdateOther  = "update_other"
	ActionSwitchOn     = "switch_on"
	ActionSwitchOff    = "switch_off"
	ActionTurnOffHere  = "turn_off_here"
	ActionStartOver    = "start_over"
	ActionLinkCluster  = "link_cluster"
	ActionOpenSettings = "open_settings"
	StepSettings       = "settings" // steps 1 and 2: main server and address
	StepThis           = "this"     // the script of this server
	StepOther          = "other"    // the script of the other server(s)
	StepTest           = "test"
	StepRouter         = "router"
)

// FlowNode is what the flow needs to know about one member.
type FlowNode struct {
	Label         string
	Installed     bool // marker (or generated config) found on that server
	SettingsMatch bool // what is installed there equals the current settings
	Reachable     bool // its Dunree answered
	Held          bool
	Stopped       bool // keepalived is known to be stopped there
}

// FlowInput is everything FlowState decides from.
type FlowInput struct {
	SharedExists bool
	Enabled      bool
	Drafting     bool // the user opened the form, nothing saved yet (browser only)
	SelfIdx      int  // index of this server in Nodes, -1 when it is no member
	Nodes        []FlowNode
	MarkerHere   bool // this server has the installer's marker file
	KeepalivedUp bool // keepalived runs here
	Editable     bool // the shared settings can be changed from this server
}

// FlowStep is one step of the guided flow.
type FlowStep struct {
	ID     string `json:"id"`
	Status string `json:"status"` // done, current, todo, hidden
}

// FlowButton is a button the page shows.
type FlowButton struct {
	Label  string `json:"label"`
	Action string `json:"action"`
}

// Flow is the answer.
type Flow struct {
	State     string       `json:"state"`
	Headline  string       `json:"headline"`
	Steps     []FlowStep   `json:"steps"`
	Primary   *FlowButton  `json:"primary,omitempty"`
	Secondary []FlowButton `json:"secondary"`
	// Exits offered under "More" or beside the form.
	CanCancel       bool `json:"canCancel"`
	CanStartOver    bool `json:"canStartOver"`
	CanTurnOffHere  bool `json:"canTurnOffHere"`
	StartOverHidden bool `json:"startOverHidden,omitempty"` // a follower: start over on the primary
	// PeerUnknown: the other server's state could not be read (not linked or
	// not reachable). The page words the step as "turn it on here" and does not
	// guess about the other server.
	PeerUnknown bool `json:"peerUnknown,omitempty"`
	// HereTurnedOff: this server has the installer's files but keepalived is stopped.
	HereTurnedOff bool `json:"hereTurnedOff,omitempty"`
	// Outdated lists the indexes of members that run older settings.
	Outdated []int `json:"outdated,omitempty"`
}

func steps(settings, this, other, test, router string) []FlowStep {
	return []FlowStep{{StepSettings, settings}, {StepThis, this}, {StepOther, other}, {StepTest, test}, {StepRouter, router}}
}

func nodeDone(n FlowNode) bool { return n.Installed && n.SettingsMatch && !n.Stopped }

// FlowState decides the state of the guided flow. Pure and table tested.
func FlowState(in FlowInput) Flow {
	f := Flow{Secondary: []FlowButton{}}
	self := FlowNode{}
	if in.SelfIdx >= 0 && in.SelfIdx < len(in.Nodes) {
		self = in.Nodes[in.SelfIdx]
	}
	hereInstalled := in.MarkerHere || self.Installed
	f.CanTurnOffHere = hereInstalled || in.KeepalivedUp
	f.HereTurnedOff = hereInstalled && (self.Stopped || (in.SelfIdx < 0 && !in.KeepalivedUp && in.MarkerHere))
	anyInstalled := hereInstalled
	for _, n := range in.Nodes {
		if n.Installed {
			anyInstalled = true
		}
	}
	turnOff := FlowButton{"Turn off on this server", ActionTurnOffHere}
	startOver := FlowButton{"Start over", ActionStartOver}

	switch {
	case !in.SharedExists:
		if in.Drafting {
			f.State, f.Headline = FlowDrafting, "Set up a floating IP"
			f.Steps = steps(flowStepCurrent, flowStepTodo, flowStepTodo, flowStepTodo, flowStepTodo)
			f.Primary = &FlowButton{"Save and continue", ActionSave}
			f.Secondary = append(f.Secondary, FlowButton{"Cancel setup", ActionCancelDraft})
			f.CanCancel = true
			return f
		}
		if in.MarkerHere {
			f.State, f.Headline = FlowElsewhere, "This server already runs a floating IP"
			f.Steps = steps(flowStepHidden, flowStepHidden, flowStepHidden, flowStepHidden, flowStepHidden)
			f.Primary = &FlowButton{"Link this server to the cluster", ActionLinkCluster}
			f.Secondary = append(f.Secondary, turnOff)
			if in.Editable {
				f.Secondary = append(f.Secondary, startOver)
				f.CanStartOver = true
			} else {
				f.StartOverHidden = true
			}
			return f
		}
		f.State, f.Headline = FlowNotSetUp, "Set up a floating IP"
		f.Steps = steps(flowStepHidden, flowStepHidden, flowStepHidden, flowStepHidden, flowStepHidden)
		f.Primary = &FlowButton{"Set up a floating IP", ActionStart}
		return f
	case !in.Enabled:
		f.State, f.Headline = FlowOff, "The floating IP is switched off in Dunree"
		f.Steps = steps(flowStepDone, flowStepDone, flowStepDone, flowStepHidden, flowStepHidden)
		f.Primary = &FlowButton{"Switch on", ActionSwitchOn}
		if f.CanTurnOffHere {
			f.Secondary = append(f.Secondary, turnOff)
		}
		if in.Editable {
			f.Secondary = append(f.Secondary, startOver)
			f.CanStartOver = true
		} else {
			f.StartOverHidden = true
		}
		return f
	}

	// enabled settings exist
	others := 0
	othersDone, othersUnreachable := 0, 0
	var outdated []int
	for i, n := range in.Nodes {
		if n.Installed && !n.SettingsMatch {
			outdated = append(outdated, i)
		}
		if i == in.SelfIdx {
			continue
		}
		others++
		if nodeDone(n) {
			othersDone++
		}
		if !n.Reachable {
			othersUnreachable++
		}
	}
	f.PeerUnknown = othersUnreachable > 0 && othersDone < others
	f.Outdated = outdated
	selfDone := nodeDone(self)
	allOthers := others > 0 && othersDone == others

	switch {
	case len(outdated) > 0:
		f.State, f.Headline = FlowMismatch, "A server runs older settings"
		this, other := flowStepDone, flowStepDone
		for _, i := range outdated {
			if i == in.SelfIdx {
				this = flowStepCurrent
			} else {
				other = flowStepCurrent
			}
		}
		f.Steps = steps(flowStepDone, this, other, flowStepTodo, flowStepTodo)
		if this == flowStepCurrent {
			f.Primary = &FlowButton{"Update this server", ActionUpdateThis}
		} else {
			f.Primary = &FlowButton{"Update the other server", ActionUpdateOther}
		}
	case selfDone && (allOthers || others == 0):
		f.State, f.Headline = FlowBothDone, "Floating IP is on"
		f.Steps = steps(flowStepDone, flowStepDone, flowStepDone, flowStepCurrent, flowStepTodo)
		f.Primary = &FlowButton{"Test it", ActionTest}
	case !selfDone && allOthers:
		f.State, f.Headline = FlowOtherDoneThis, "Turn on floating IP on this server"
		f.Steps = steps(flowStepHidden, flowStepCurrent, flowStepHidden, flowStepTodo, flowStepTodo)
		f.Primary = &FlowButton{"Copy script", ActionCopyThis}
	case selfDone:
		f.State, f.Headline = FlowThisDoneOther, "Now turn it on on the other server"
		f.Steps = steps(flowStepDone, flowStepDone, flowStepCurrent, flowStepTodo, flowStepTodo)
		f.Primary = &FlowButton{"Copy script", ActionCopyOther}
	default:
		f.State, f.Headline = FlowFirstPending, "Turn on floating IP on this server"
		f.Steps = steps(flowStepDone, flowStepCurrent, flowStepTodo, flowStepTodo, flowStepTodo)
		f.Primary = &FlowButton{"Copy script", ActionCopyThis}
		// Nothing runs anywhere yet: leaving is a plain cancel.
		if !anyInstalled && in.Editable {
			f.CanCancel = true
			f.Secondary = append(f.Secondary, FlowButton{"Cancel setup", ActionCancelSetup})
		}
	}
	if f.CanTurnOffHere {
		f.Secondary = append(f.Secondary, turnOff)
	}
	if !f.CanCancel {
		if in.Editable {
			f.CanStartOver = true
			f.Secondary = append(f.Secondary, startOver)
		} else {
			f.StartOverHidden = true
		}
	}
	return f
}
