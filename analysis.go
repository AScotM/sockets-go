package main

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

type AddressFilter struct {
	Prefix netip.Prefix
}

func parseAddressFilter(value string) (AddressFilter, error) {
	prefix, err := netip.ParsePrefix(value)
	if err == nil {
		return AddressFilter{Prefix: prefix.Masked()}, nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return AddressFilter{}, err
	}
	if address.Zone() != "" {
		return AddressFilter{}, fmt.Errorf("scoped addresses are not supported: %s", value)
	}
	return AddressFilter{Prefix: netip.PrefixFrom(address, address.BitLen())}, nil
}

func (filter AddressFilter) matches(endpoint *Endpoint) bool {
	if !filter.Prefix.IsValid() {
		return true
	}
	if endpoint == nil {
		return false
	}
	if filter.Prefix.Contains(endpoint.Address) {
		return true
	}
	return filter.Prefix.Contains(endpoint.Address.Unmap())
}

func matchesProtocol(row Socket, selectors map[string]bool) bool {
	if len(selectors) == 0 || selectors["all"] {
		return true
	}
	if selectors[row.Protocol] {
		return true
	}
	if row.Family == "ipv4" {
		return selectors[row.Protocol+"4"]
	}
	if row.Family == "ipv6" {
		return selectors[row.Protocol+"6"]
	}
	return false
}

func matchesSocket(row Socket, config Config) bool {
	if !matchesProtocol(row, config.Protocols) {
		return false
	}
	if config.Family != "all" && row.Family != config.Family {
		return false
	}
	if config.Listen && row.State != "LISTEN" {
		return false
	}
	if len(config.States) > 0 && !config.States[row.State] {
		return false
	}
	if config.UID >= 0 && (row.UID == nil || *row.UID != uint64(config.UID)) {
		return false
	}
	if !config.Local.matches(row.Local) || !config.Remote.matches(row.Remote) {
		return false
	}
	transport := row.Protocol == "tcp" || row.Protocol == "udp" || row.Protocol == "udplite"
	if config.LocalPort >= 0 && (!transport || row.Local == nil || int(row.Local.Port) != config.LocalPort) {
		return false
	}
	if config.RemotePort >= 0 && (!transport || row.Remote == nil || int(row.Remote.Port) != config.RemotePort) {
		return false
	}
	if config.OwnerPID > 0 {
		for _, owner := range row.Owners {
			if owner.PID == config.OwnerPID {
				return true
			}
		}
		return false
	}
	return true
}

func saturatingAdd(first, second uint64) uint64 {
	if ^uint64(0)-first < second {
		return ^uint64(0)
	}
	return first + second
}

func summarize(rows []Socket, config Config) (Summary, []Socket) {
	summary := Summary{Records: len(rows), Tables: make(map[string]TableSummary)}
	selected := make([]Socket, 0)
	for _, row := range rows {
		table := summary.Tables[row.Table]
		if table.States == nil {
			table.States = make(map[string]int)
		}
		table.Records++
		if matchesSocket(row, config) {
			selected = append(selected, row)
			table.Selected++
			table.States[row.State]++
			if row.QueueUnit == "bytes" && row.TxQueue != nil && row.RxQueue != nil {
				table.TxBytes = saturatingAdd(table.TxBytes, *row.TxQueue)
				table.RxBytes = saturatingAdd(table.RxBytes, *row.RxQueue)
				table.QueueRows++
			}
		}
		summary.Tables[row.Table] = table
	}
	summary.Selected = len(selected)
	return summary, selected
}

func queueCompare(first, second *uint64) int {
	switch {
	case first == nil && second == nil:
		return 0
	case first == nil:
		return 1
	case second == nil:
		return -1
	case *first > *second:
		return -1
	case *first < *second:
		return 1
	default:
		return 0
	}
}

func endpointCompare(first, second *Endpoint) int {
	switch {
	case first == nil && second == nil:
		return 0
	case first == nil:
		return 1
	case second == nil:
		return -1
	default:
		if order := first.Address.Compare(second.Address); order != 0 {
			return order
		}
		if first.Port < second.Port {
			return -1
		}
		if first.Port > second.Port {
			return 1
		}
		return 0
	}
}

func sortSockets(rows []Socket, sortBy string) {
	sort.SliceStable(rows, func(i, j int) bool {
		first, second := rows[i], rows[j]
		var order int
		switch sortBy {
		case "tx":
			order = queueCompare(first.TxQueue, second.TxQueue)
		case "rx":
			order = queueCompare(first.RxQueue, second.RxQueue)
		case "local":
			order = endpointCompare(first.Local, second.Local)
		case "remote":
			order = endpointCompare(first.Remote, second.Remote)
		case "state":
			order = strings.Compare(first.State, second.State)
		case "inode":
			if first.Inode < second.Inode {
				order = -1
			} else if first.Inode > second.Inode {
				order = 1
			}
		case "owners":
			order = len(second.Owners) - len(first.Owners)
		}
		if order != 0 {
			return order < 0
		}
		if first.Table != second.Table {
			return first.Table < second.Table
		}
		if first.State != second.State {
			return first.State < second.State
		}
		if order := endpointCompare(first.Local, second.Local); order != 0 {
			return order < 0
		}
		return first.identity() < second.identity()
	})
}

func completeTables(sources []SourceStatus) map[string]bool {
	tables := make(map[string]bool)
	for _, source := range sources {
		if source.Status == "ok" {
			tables[source.Name] = true
		}
	}
	return tables
}

func compareSnapshots(previous, current []Socket, previousSources, currentSources []SourceStatus) ChangeSummary {
	result := ChangeSummary{ComparedTables: []string{}, ExcludedTables: []string{}}
	beforeOK, afterOK := completeTables(previousSources), completeTables(currentSources)
	comparable := make(map[string]bool)
	for _, table := range socketTables {
		if beforeOK[table.Name] && afterOK[table.Name] {
			comparable[table.Name] = true
			result.ComparedTables = append(result.ComparedTables, table.Name)
		} else {
			result.ExcludedTables = append(result.ExcludedTables, table.Name)
		}
	}
	before := make(map[string]map[string]int)
	after := make(map[string]map[string]int)
	for _, row := range previous {
		if comparable[row.Table] {
			key := row.identity()
			if before[key] == nil {
				before[key] = make(map[string]int)
			}
			before[key][row.State]++
		}
	}
	for _, row := range current {
		if comparable[row.Table] {
			key := row.identity()
			if after[key] == nil {
				after[key] = make(map[string]int)
			}
			after[key][row.State]++
		}
	}
	keys := make(map[string]bool)
	for key := range before {
		keys[key] = true
	}
	for key := range after {
		keys[key] = true
	}
	for key := range keys {
		oldStates, newStates := before[key], after[key]
		oldRemaining, newRemaining := 0, 0
		for state, count := range oldStates {
			if difference := count - newStates[state]; difference > 0 {
				oldRemaining += difference
			}
		}
		for state, count := range newStates {
			if difference := count - oldStates[state]; difference > 0 {
				newRemaining += difference
			}
		}
		changed := oldRemaining
		if newRemaining < changed {
			changed = newRemaining
		}
		result.StateChanges += changed
		result.Appeared += newRemaining - changed
		result.Disappeared += oldRemaining - changed
	}
	return result
}
