package main

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

func terminalSafe(value string) string {
	if value == "" {
		return "-"
	}
	return strings.Map(func(character rune) rune {
		if unicode.IsPrint(character) {
			return character
		}
		return '?'
	}, value)
}

func limitedText(value string, length int) string {
	value = terminalSafe(value)
	runes := []rune(value)
	if len(runes) <= length {
		return value
	}
	return string(runes[:length-3]) + "..."
}

func uintText(value *uint64) string {
	if value == nil {
		return "-"
	}
	return strconv.FormatUint(*value, 10)
}

func ownerText(owners []Owner, enabled bool) string {
	if !enabled {
		return "-"
	}
	if len(owners) == 0 {
		return "unresolved"
	}
	parts := make([]string, 0, len(owners))
	for _, owner := range owners {
		parts = append(parts, fmt.Sprintf("%d/%s", owner.PID, terminalSafe(owner.Command)))
	}
	return strings.Join(parts, ",")
}

func humanBytes(value int64) string {
	if value < 1024 {
		return fmt.Sprintf("%d B", value)
	}
	size := float64(value)
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	index := 0
	for size >= 1024 && index < len(units)-1 {
		size /= 1024
		index++
	}
	return fmt.Sprintf("%.2f %s", size, units[index])
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func writeCounterGroups(writer io.Writer, title string, groups []CounterGroup) {
	fmt.Fprintf(writer, "\n%s\n", title)
	if len(groups) == 0 {
		fmt.Fprintln(writer, "  unavailable")
		return
	}
	for _, group := range groups {
		parts := make([]string, 0, len(group.Values))
		for _, key := range sortedKeys(group.Values) {
			value := group.Values[key]
			if bytes, ok := group.Bytes[key]; ok {
				unit := "pages"
				if key == "memory" {
					unit = "bytes"
				}
				parts = append(parts, fmt.Sprintf("%s=%d %s (%s)", terminalSafe(key), value, unit, humanBytes(bytes)))
			} else {
				parts = append(parts, fmt.Sprintf("%s=%d", terminalSafe(key), value))
			}
		}
		fmt.Fprintf(writer, "  %-10s %s\n", terminalSafe(group.Name), strings.Join(parts, "  "))
	}
}

func writeSummary(writer io.Writer, snapshot Snapshot) {
	fmt.Fprintf(writer, "\nsockets-go %s | %s\n", snapshot.Version, snapshot.Timestamp.Format("2006-01-02 15:04:05 MST"))
	namespace := terminalSafe(snapshot.Namespace)
	if snapshot.NamespacePID > 0 {
		fmt.Fprintf(writer, "Network namespace: %s (PID %d)\n", namespace, snapshot.NamespacePID)
	} else {
		fmt.Fprintf(writer, "Network namespace: %s (current)\n", namespace)
	}
	fmt.Fprintf(writer, "Page size: %d B | Collection: %.2f ms | Table rows: %d | Selected: %d\n",
		snapshot.PageSize, snapshot.DurationMS, snapshot.Summary.Records, snapshot.Summary.Selected)
	writeCounterGroups(writer, "Socket accounting (sockstat)", snapshot.Sockstat.IPv4)
	writeCounterGroups(writer, "IPv6 socket accounting (sockstat6)", snapshot.Sockstat.IPv6)

	fmt.Fprintln(writer, "\nProtocol tables (states and byte queues for selected rows)")
	fmt.Fprintf(writer, "%-10s %8s %8s %14s %14s  %s\n", "TABLE", "ROWS", "SELECTED", "TX B", "RX B", "STATES")
	for _, table := range socketTables {
		summary, exists := snapshot.Summary.Tables[table.Name]
		status := ""
		for _, source := range snapshot.Sources {
			if source.Name == table.Name {
				status = source.Status
				break
			}
		}
		if !exists && status != "ok" {
			continue
		}
		tx, rx := "-", "-"
		if summary.QueueRows > 0 {
			tx = strconv.FormatUint(summary.TxBytes, 10)
			rx = strconv.FormatUint(summary.RxBytes, 10)
		}
		states := make([]string, 0, len(summary.States))
		for _, state := range sortedKeys(summary.States) {
			states = append(states, fmt.Sprintf("%s=%d", state, summary.States[state]))
		}
		fmt.Fprintf(writer, "%-10s %8d %8d %14s %14s  %s\n",
			table.Name, summary.Records, summary.Selected, tx, rx, strings.Join(states, " "))
	}
	fmt.Fprintln(writer, "\nSource coverage")
	for _, source := range snapshot.Sources {
		fmt.Fprintf(writer, "  %-10s %-10s records=%d skipped=%d\n",
			source.Name, source.Status, source.Records, source.Skipped)
		if source.Status != "ok" {
			for _, issue := range source.Issues {
				fmt.Fprintf(writer, "    %s\n", terminalSafe(issue))
			}
		}
	}
	if snapshot.OwnerCoverage.Enabled {
		coverage := snapshot.OwnerCoverage
		fmt.Fprintf(writer, "\nOwner scan: processes=%d read=%d skipped=%d inaccessible FD links=%d matched rows=%d unresolved unique inodes=%d\n",
			coverage.ProcessesSeen, coverage.ProcessesRead, coverage.ProcessesSkipped,
			coverage.FDLinksSkipped, coverage.MatchedSockets, coverage.UnmatchedInodes)
		if coverage.Error != "" {
			fmt.Fprintf(writer, "  %s\n", terminalSafe(coverage.Error))
		}
	}
	if snapshot.Changes != nil {
		changes := snapshot.Changes
		fmt.Fprintf(writer, "\nObserved table changes: appeared=%d disappeared=%d state changes=%d compared=%d excluded=%d\n",
			changes.Appeared, changes.Disappeared, changes.StateChanges,
			len(changes.ComparedTables), len(changes.ExcludedTables))
	}
}

func writeRows(writer io.Writer, snapshot Snapshot, details bool) {
	fmt.Fprintln(writer, "\nSocket inventory")
	fmt.Fprintf(writer, "%-9s %-13s %-24s %-24s %9s %9s %-8s %9s  %s\n",
		"TABLE", "STATE", "LOCAL / PATH", "REMOTE", "TX", "RX", "Q UNIT", "INODE", "OWNER")
	for _, socket := range snapshot.Sockets {
		queueUnit := socket.QueueUnit
		if queueUnit == "listen_backlog" {
			queueUnit = "backlog"
		}
		fmt.Fprintf(writer, "%-9s %-13s %-24s %-24s %9s %9s %-8s %9d  %s\n",
			socket.Table, socket.State, limitedText(socket.localText(), 24),
			limitedText(socket.remoteText(), 24), uintText(socket.TxQueue), uintText(socket.RxQueue),
			terminalSafe(queueUnit), socket.Inode, limitedText(ownerText(socket.Owners, snapshot.OwnerCoverage.Enabled), 42))
		if details || socket.Family == "ipv6" || len([]rune(socket.localText())) > 24 ||
			len([]rune(socket.remoteText())) > 24 {
			fmt.Fprintf(writer, "  local=%s remote=%s uid=%s queue_unit=%s\n",
				terminalSafe(socket.localText()), terminalSafe(socket.remoteText()),
				uintText(socket.UID), terminalSafe(socket.QueueUnit))
		}
		if details {
			if socket.Family == "unix" {
				fmt.Fprintf(writer, "  type=%s flags=%s refs=%s\n",
					terminalSafe(socket.UnixType), uintText(socket.UnixFlags), uintText(socket.UnixRefs))
			} else {
				fmt.Fprintf(writer, "  timer=%s timer_ticks=%s retransmits=%s drops=%s\n",
					uintText(socket.Timer), uintText(socket.TimerTicks),
					uintText(socket.Retransmits), uintText(socket.Drops))
			}
			for _, owner := range socket.Owners {
				fmt.Fprintf(writer, "  pid=%d command=%s uid=%s fds=%v unit=%s cgroup=%s\n",
					owner.PID, terminalSafe(owner.Command), uintText(owner.UID),
					owner.FDs, terminalSafe(owner.Unit), terminalSafe(owner.Cgroup))
			}
		}
	}
	if len(snapshot.Sockets) == 0 {
		fmt.Fprintln(writer, "  No matching socket rows.")
	}
	if snapshot.Omitted > 0 {
		fmt.Fprintf(writer, "  Additional matching rows not shown: %d (use --all)\n", snapshot.Omitted)
	}
}

func writeSnapshot(writer io.Writer, snapshot Snapshot, config Config) error {
	if config.JSON {
		encoder := json.NewEncoder(writer)
		if config.Pretty {
			encoder.SetIndent("", "  ")
		}
		return encoder.Encode(snapshot)
	}
	var text strings.Builder
	writeSummary(&text, snapshot)
	if !config.SummaryOnly {
		writeRows(&text, snapshot, config.Details)
	}
	_, err := io.WriteString(writer, text.String())
	return err
}
