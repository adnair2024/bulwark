package audit

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

var fileChecks = []Check{
	{"FILE-01", "Files", "/etc/passwd has safe permissions", Medium, passwdPerms},
	{"FILE-02", "Files", "/etc/shadow is not readable by other users", High, shadowPerms},
	{"FILE-03", "Files", "No world-writable files in /etc", Medium, worldWritableEtc},
	{"FILE-04", "Files", "/tmp has the sticky bit set", Medium, tmpSticky},
	{"FILE-05", "Files", "No unexpected SUID/SGID programs", Medium, unexpectedSetID},
	{"FILE-06", "Files", "/tmp is mounted with nodev, nosuid and noexec", Low, tmpMountOptions},
	{"FILE-07", "Files", "/dev/shm is mounted with nodev, nosuid and noexec", Low, shmMountOptions},
}

const (
	permGroupWrite = 0o020
	permOtherWrite = 0o002
	permOtherAll   = 0o007
	permSticky     = 0o1000
)

func passwdPerms(s *System) Outcome {
	st, ok := s.Stat("/etc/passwd")
	if !ok {
		return skip("Could not stat /etc/passwd.")
	}
	if st.Perm&(permGroupWrite|permOtherWrite) != 0 {
		return fail(fmt.Sprintf("/etc/passwd is writable by group/others (%#o).", st.Perm&0o777),
			"Run: sudo chmod 644 /etc/passwd")
	}
	return pass(fmt.Sprintf("Mode %#o.", st.Perm&0o777))
}

func shadowPerms(s *System) Outcome {
	st, ok := s.Stat("/etc/shadow")
	if !ok {
		return skip("/etc/shadow not found.")
	}
	if st.Perm&(permOtherAll|permGroupWrite) != 0 {
		return fail(fmt.Sprintf("/etc/shadow mode is %#o; password hashes may be exposed.", st.Perm&0o777),
			"Run: sudo chmod 640 /etc/shadow (or 600 on Arch)")
	}
	return pass(fmt.Sprintf("Mode %#o.", st.Perm&0o777))
}

func worldWritableEtc(s *System) Outcome {
	if st, ok := s.Stat("/etc"); !ok || !st.IsDir {
		return skip("/etc not found.")
	}
	var found []string
	s.Walk("/etc", func(p string, fi fs.FileInfo) {
		m := fi.Mode()
		if m&fs.ModeSymlink != 0 {
			return
		}
		if m&0o002 != 0 && m&fs.ModeSticky == 0 {
			found = append(found, p)
		}
	})
	if len(found) == 0 {
		return pass("No world-writable files or directories in /etc.")
	}
	shown := strings.Join(found[:min(len(found), 10)], ", ")
	if len(found) > 10 {
		shown += fmt.Sprintf(" (+%d more)", len(found)-10)
	}
	return fail(fmt.Sprintf("%d world-writable path(s): %s", len(found), shown),
		"Remove world-write: sudo chmod o-w <path>")
}

func tmpSticky(s *System) Outcome {
	st, ok := s.Stat("/tmp")
	if !ok {
		return skip("/tmp not found.")
	}
	if st.Perm&permOtherWrite != 0 && st.Perm&permSticky == 0 {
		return fail("/tmp is world-writable without the sticky bit; users can delete each other's files.",
			"Run: sudo chmod 1777 /tmp")
	}
	return pass(fmt.Sprintf("Mode %#o.", st.Perm))
}

// setIDDirs are the program directories scanned for SUID/SGID files. On
// merged-/usr systems /bin and /sbin are symlinks to /usr; duplicates are
// dropped by file identity.
var setIDDirs = []string{"/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin"}

// knownSetID are programs that distros ship SUID or SGID on purpose.
var knownSetID = map[string]bool{
	"at": true, "bsd-write": true, "chage": true, "chfn": true, "chsh": true,
	"crontab": true, "dotlockfile": true, "expiry": true, "fusermount": true,
	"fusermount3": true, "gpasswd": true, "ksu": true, "locate": true,
	"mlocate": true, "mount": true, "mount.cifs": true, "mount.nfs": true,
	"newgidmap": true, "newgrp": true, "newuidmap": true, "ntfs-3g": true,
	"pam_extrausers_chkpwd": true, "pam_timestamp_check": true,
	"passwd": true, "pkexec": true, "ping": true, "plocate": true, "sg": true,
	"ssh-agent": true, "su": true, "sudo": true, "sudoedit": true,
	"umount": true, "unix_chkpwd": true, "userhelper": true, "wall": true,
	"write": true, "Xorg.wrap": true,
}

func unexpectedSetID(s *System) Outcome {
	scanned := false
	var seen []fs.FileInfo
	var found []string
	for _, dir := range setIDDirs {
		if st, ok := s.Stat(dir); !ok || !st.IsDir {
			continue
		}
		scanned = true
		s.Walk(dir, func(p string, fi fs.FileInfo) {
			m := fi.Mode()
			if !m.IsRegular() || m&(fs.ModeSetuid|fs.ModeSetgid) == 0 || knownSetID[filepath.Base(p)] {
				return
			}
			for _, prev := range seen {
				if os.SameFile(prev, fi) {
					return
				}
			}
			seen = append(seen, fi)
			found = append(found, p)
		})
	}
	if !scanned {
		return skip("No program directories found to scan.")
	}
	if len(found) == 0 {
		return pass("Only well-known programs are SUID/SGID.")
	}
	shown := strings.Join(found[:min(len(found), 10)], ", ")
	if len(found) > 10 {
		shown += fmt.Sprintf(" (+%d more)", len(found)-10)
	}
	return warn(fmt.Sprintf("%d SUID/SGID program(s) not on the known list: %s", len(found), shown),
		"Check which package owns each one (pacman -Qo, dpkg -S, or rpm -qf). If it doesn't need to run with raised privileges, remove the bit: sudo chmod u-s,g-s <path>")
}

// hardenedMountOpts are the options CIS recommends for scratch filesystems.
var hardenedMountOpts = []string{"nodev", "nosuid", "noexec"}

// mountOptions returns the options of the filesystem mounted at mountpoint,
// from /proc/mounts. The last entry wins, since a later mount hides earlier
// ones. mounted is false if nothing is mounted there; ok is false if the
// mount table can't be read.
func mountOptions(s *System, mountpoint string) (opts map[string]bool, mounted, ok bool) {
	text, ok := s.Read("/proc/mounts")
	if !ok {
		return nil, false, false
	}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || unescapeMount(f[1]) != mountpoint {
			continue
		}
		opts = map[string]bool{}
		for _, o := range strings.Split(f[3], ",") {
			opts[o] = true
		}
		mounted = true
	}
	return opts, mounted, true
}

// unescapeMount decodes the octal escapes (\040 for a space) the kernel
// uses in /proc/mounts.
func unescapeMount(field string) string {
	if !strings.Contains(field, "\\") {
		return field
	}
	var b strings.Builder
	for i := 0; i < len(field); i++ {
		if field[i] == '\\' && i+3 < len(field) && isOctal(field[i+1:i+4]) {
			b.WriteByte((field[i+1]-'0')<<6 | (field[i+2]-'0')<<3 | (field[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(field[i])
	}
	return b.String()
}

func isOctal(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '7' {
			return false
		}
	}
	return true
}

// missingMountOpts lists the hardened options that opts lacks.
func missingMountOpts(opts map[string]bool) []string {
	var missing []string
	for _, o := range hardenedMountOpts {
		if !opts[o] {
			missing = append(missing, o)
		}
	}
	return missing
}

func tmpMountOptions(s *System) Outcome {
	opts, mounted, ok := mountOptions(s, "/tmp")
	if !ok {
		return skip("Could not read /proc/mounts.")
	}
	if !mounted {
		return warn("/tmp is not a separate filesystem, so nodev, nosuid and noexec can't be set on it.",
			"Mount /tmp separately. With systemd: sudo systemctl enable --now tmp.mount. Or add to /etc/fstab: tmpfs /tmp tmpfs defaults,nodev,nosuid,noexec 0 0 (some installers run scripts from /tmp, so test noexec first).")
	}
	if missing := missingMountOpts(opts); len(missing) > 0 {
		return warn("/tmp is mounted without "+strings.Join(missing, ", ")+".",
			"Add "+strings.Join(missing, ",")+" to the /tmp options in /etc/fstab (or a tmp.mount override), then run: sudo mount -o remount /tmp")
	}
	return pass("/tmp is mounted with nodev, nosuid and noexec.")
}

func shmMountOptions(s *System) Outcome {
	opts, mounted, ok := mountOptions(s, "/dev/shm")
	if !ok {
		return skip("Could not read /proc/mounts.")
	}
	if !mounted {
		return skip("Nothing is mounted at /dev/shm.")
	}
	if missing := missingMountOpts(opts); len(missing) > 0 {
		return warn("/dev/shm is mounted without "+strings.Join(missing, ", ")+".",
			"Add to /etc/fstab: tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0, then run: sudo mount -o remount /dev/shm")
	}
	return pass("/dev/shm is mounted with nodev, nosuid and noexec.")
}
