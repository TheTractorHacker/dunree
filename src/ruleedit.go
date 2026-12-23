// Copyright (c) 2026 Foley IT. Part of Dunree, licensed under AGPL-3.0. This file is new in Dunree.

package main

import "sync"

// ruleEditMu makes changes to proxy rules happen one after the other: each works on a copy of the published
// rule and publishes it when done, so two at once would lose one of them
var ruleEditMu sync.Mutex

// lockRuleEdits locks and returns the unlock: defer lockRuleEdits()()
func lockRuleEdits() func() {
	ruleEditMu.Lock()
	return ruleEditMu.Unlock
}
