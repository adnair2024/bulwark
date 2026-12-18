package audit

import (
	"sort"
	"strings"
)

var accountChecks = []Check{
	{"ACC-01", "Accounts", "Only root has UID 0", High, uidZero},
	{"ACC-02", "Accounts", "No accounts have an empty password", High, emptyPasswords},
	{"ACC-03", "Accounts", "Administrative (sudo/wheel) users", Low, adminUsers},
	{"ACC-04", "Accounts", "Password aging defaults", Low, passwordAging},
}

// passwdEntries returns the well-formed (7-field) lines of /etc/passwd.
func passwdEntries(s *System) [][]string {
	text, _ := s.Read("/etc/passwd")
	var entries [][]string
	for _, line := range strings.Split(text, "\n") {
		if f := strings.Split(line, ":"); len(f) >= 7 {
			entries = append(entries, f)
		}
	}
	return entries
}

func uidZero(s *System) Outcome {
	entries := passwdEntries(s)
	if len(entries) == 0 {
		return skip("Could not read /etc/passwd.")
	}
	var extra []string
	for _, e := range entries {
		if e[2] == "0" && e[0] != "root" {
			extra = append(extra, e[0])
		}
	}
	if len(extra) > 0 {
		return fail("Other accounts have UID 0: "+strings.Join(extra, ", ")+".",
			"Give these accounts a unique non-zero UID or remove them.")
	}
	return pass("root is the only UID 0 account.")
}

func emptyPasswords(s *System) Outcome {
	text, ok := s.Read("/etc/shadow")
	if !ok {
		return needsRoot(s, "/etc/shadow")
	}
	var empty []string
	for _, line := range strings.Split(text, "\n") {
		if f := strings.Split(line, ":"); len(f) >= 2 && f[1] == "" {
			empty = append(empty, f[0])
		}
	}
	if len(empty) > 0 {
		return fail("Accounts with no password: "+strings.Join(empty, ", ")+".",
			"Set a password (passwd USER) or lock the account (passwd -l USER).")
	}
	return pass("Every account has a password or is locked.")
}

func adminUsers(s *System) Outcome {
	text, ok := s.Read("/etc/group")
	if !ok {
		return skip("Could not read /etc/group.")
	}
	set := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 4 || f[3] == "" || (f[0] != "sudo" && f[0] != "wheel" && f[0] != "admin") {
			continue
		}
		for _, u := range strings.Split(f[3], ",") {
			if u != "" {
				set[u] = true
			}
		}
	}
	if len(set) == 0 {
		return info("No members in sudo/wheel/admin groups.")
	}
	admins := make([]string, 0, len(set))
	for u := range set {
		admins = append(admins, u)
	}
	sort.Strings(admins)
	return info("Admin users: " + strings.Join(admins, ", ") + ". Confirm each one still needs admin rights.")
}

// loginDefs returns the key/value settings in /etc/login.defs, skipping
// comments. ok is false when the file can't be read.
func loginDefs(s *System) (map[string]string, bool) {
	text, ok := s.Read("/etc/login.defs")
	if !ok {
		return nil, false
	}
	defs := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && !strings.HasPrefix(f[0], "#") {
			defs[f[0]] = f[1]
		}
	}
	return defs, true
}

// passwordAging reports the aging defaults new accounts get. It's review-only:
// CIS asks for a 365-day maximum, but NIST SP 800-63B advises against forced
// periodic changes, so neither answer is scored.
func passwordAging(s *System) Outcome {
	defs, ok := loginDefs(s)
	if !ok {
		return skip("Could not read /etc/login.defs.")
	}
	get := func(key string) string {
		if v, ok := defs[key]; ok {
			return v
		}
		return "unset"
	}
	maxDays := get("PASS_MAX_DAYS")
	detail := "New accounts get PASS_MAX_DAYS " + maxDays + ", PASS_MIN_DAYS " + get("PASS_MIN_DAYS") +
		", PASS_WARN_AGE " + get("PASS_WARN_AGE") + "."
	if maxDays == "unset" || maxDays == "99999" {
		detail += " Passwords never expire, which NIST SP 800-63B accepts; CIS benchmarks ask for 365 days or less."
	}
	return info(detail)
}
