package uauthn

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var b64url = base64.RawURLEncoding

type Passkey struct {
	ID  []byte
	Alg int
	Key []byte // SubjectPublicKeyInfo (DER)
}

func (p Passkey) String() string {
	return "passkey:" + b64url.EncodeToString(p.ID) + ":" + strconv.Itoa(p.Alg) + ":" + b64url.EncodeToString(p.Key)
}

func parsePasskey(s string) (Passkey, bool) {
	rest, ok := strings.CutPrefix(s, "passkey:")
	if !ok {
		return Passkey{}, false
	}
	f := strings.Split(rest, ":")
	if len(f) != 3 {
		return Passkey{}, false
	}
	id, err1 := b64url.DecodeString(f[0])
	alg, err2 := strconv.Atoi(f[1])
	key, err3 := b64url.DecodeString(f[2])
	if err1 != nil || err2 != nil || err3 != nil || len(id) == 0 {
		return Passkey{}, false
	}
	return Passkey{ID: id, Alg: alg, Key: key}, true
}

// One user per line: the UID (8 hex digits), an optional name, and tab-separated credentials.
type passwdLine struct {
	raw          string
	isUser       bool
	uid          uint32
	name         string
	passwordHash string
	matcherNames []string
	expiresAt    time.Time
	expiryText   string
	fields       []string
}

func parseUID(s string) (uint32, bool) {
	if len(s) != 8 {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 16, 32)
	return uint32(v), err == nil
}

func parsePasswd(data []byte) ([]passwdLine, error) {
	var lines []passwdLine
	uids := make(map[uint32]bool)
	for n, raw := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		l := passwdLine{raw: raw}
		if t := strings.TrimSpace(raw); t != "" && t[0] != '#' {
			f := strings.Split(raw, "\t")
			uid, ok := parseUID(f[0])
			if !ok || len(f) < 2 {
				return nil, fmt.Errorf("passwd:%d: missing UID", n+1)
			}
			if err := ValidUserName(f[1]); err != nil {
				return nil, fmt.Errorf("passwd:%d: %w", n+1, err)
			}
			if uids[uid] {
				return nil, fmt.Errorf("passwd:%d: duplicate UID %08x", n+1, uid)
			}
			uids[uid] = true
			l.isUser, l.uid, l.name = true, uid, f[1]
			for _, v := range f[2:] {
				if value, ok := strings.CutPrefix(v, "matcher_names:"); ok {
					l.matcherNames = strings.Split(value, ",")
				} else if value, ok := strings.CutPrefix(v, "expires_at:"); ok {
					deadline, err := time.Parse(time.RFC3339, value)
					if err != nil {
						deadline, err = time.ParseInLocation("2006-01-02T15:04:05", value, time.Local)
					}
					if err != nil {
						return nil, fmt.Errorf("passwd:%d: invalid expires_at: %w", n+1, err)
					}
					l.expiresAt, l.expiryText = deadline, value
				} else if isPasswordHash(v) {
					l.passwordHash = v
				} else if v != "" {
					l.fields = append(l.fields, v)
				}
			}
		}
		lines = append(lines, l)
	}
	if n := len(lines); n > 0 && lines[n-1].raw == "" {
		lines = lines[:n-1]
	}
	return lines, nil
}

func formatPasswd(lines []passwdLine) []byte {
	var b bytes.Buffer
	for _, l := range lines {
		if !l.isUser {
			b.WriteString(l.raw)
		} else {
			fmt.Fprintf(&b, "%08x\t%s", l.uid, l.name)
			if l.passwordHash != "" {
				b.WriteByte('\t')
				b.WriteString(l.passwordHash)
			}
			if l.matcherNames != nil {
				b.WriteString("\tmatcher_names:")
				b.WriteString(strings.Join(l.matcherNames, ","))
			}
			if l.expiryText != "" {
				b.WriteString("\texpires_at:")
				b.WriteString(l.expiryText)
			}
			for _, field := range l.fields {
				b.WriteByte('\t')
				b.WriteString(field)
			}
		}
		b.WriteByte('\n')
	}
	return b.Bytes()
}

func newUID(lines []passwdLine) (uint32, error) {
	var b [4]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		uid := binary.BigEndian.Uint32(b[:])
		taken := false
		for _, l := range lines {
			if l.isUser && l.uid == uid {
				taken = true
				break
			}
		}
		if !taken {
			return uid, nil
		}
	}
}

func ValidUserName(name string) error {
	if strings.TrimSpace(name) != name || strings.HasPrefix(name, "#") || strings.ContainsAny(name, "\t\r\n") {
		return fmt.Errorf("invalid user name %q", name)
	}
	return nil
}

type Users struct {
	store Backend
	mu    sync.Mutex
	size  int64
	mod   time.Time
	lines []passwdLine
}

func NewUsers(store Backend) *Users { return &Users{store: store, size: -1} }

func (u *Users) load() error {
	size, mod, err := u.store.Stat()
	if errors.Is(err, fs.ErrNotExist) {
		u.lines, u.size, u.mod = nil, -1, time.Time{}
		return nil
	}
	if err != nil {
		return err
	}
	if size == u.size && mod.Equal(u.mod) {
		return nil
	}
	data, err := u.store.Load()
	if err != nil {
		return err
	}
	lines, err := parsePasswd(data)
	if err != nil {
		return err
	}
	u.lines, u.size, u.mod = lines, size, mod
	return nil
}

func (u *Users) findByName(name string) *passwdLine {
	if name == "" {
		return nil
	}
	for i := range u.lines {
		if u.lines[i].isUser && u.lines[i].name == name {
			return &u.lines[i]
		}
	}
	return nil
}

func (u *Users) UID(name string) (uint32, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.load() != nil {
		return 0, false
	}
	if l := u.findByName(name); l != nil {
		return l.uid, true
	}
	return 0, false
}

func (u *Users) Name(uid uint32) (string, bool) {
	user, ok := u.userByUID(uid)
	return user.name, ok
}

func (u *Users) activeName(uid uint32, now time.Time, matcherName string) (string, bool) {
	user, ok := u.userByUID(uid)
	if !ok || (user.expiryText != "" && !now.Before(user.expiresAt)) {
		return "", false
	}
	if user.matcherNames != nil && (matcherName == "" || !slices.Contains(user.matcherNames, matcherName)) {
		return "", false
	}
	return user.name, true
}

func (u *Users) userByUID(uid uint32) (passwdLine, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.load() != nil {
		return passwdLine{}, false
	}
	for _, l := range u.lines {
		if l.isUser && l.uid == uid {
			return l, true
		}
	}
	return passwdLine{}, false
}

func (u *Users) VerifyUserPassword(name, password string) (uint32, bool) {
	u.mu.Lock()
	var uid uint32
	var hash string
	if u.load() == nil {
		if l := u.findByName(name); l != nil {
			uid, hash = l.uid, l.passwordHash
		}
	}
	u.mu.Unlock()
	if VerifyPassword(hash, password) {
		return uid, true
	}
	return 0, false
}

func (u *Users) Passkeys(uid uint32) []Passkey {
	u.mu.Lock()
	defer u.mu.Unlock()
	var keys []Passkey
	if u.load() != nil {
		return nil
	}
	for _, l := range u.lines {
		if !l.isUser || l.uid != uid {
			continue
		}
		for _, f := range l.fields {
			if pk, ok := parsePasskey(f); ok {
				keys = append(keys, pk)
			}
		}
		break
	}
	return keys
}

func (u *Users) FindPasskey(id []byte) (uint32, Passkey, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.load() != nil {
		return 0, Passkey{}, false
	}
	for _, l := range u.lines {
		for _, f := range l.fields {
			if pk, ok := parsePasskey(f); ok && bytes.Equal(pk.ID, id) {
				return l.uid, pk, true
			}
		}
	}
	return 0, Passkey{}, false
}

func (u *Users) AddPasskey(uid uint32, pk Passkey) error {
	return u.update(func(lines []passwdLine) ([]passwdLine, error) {
		for i := range lines {
			if lines[i].isUser && lines[i].uid == uid {
				lines[i].fields = append(lines[i].fields, pk.String())
				return lines, nil
			}
		}
		return nil, fmt.Errorf("unknown user UID %08x", uid)
	})
}

func (u *Users) SetPassword(name, hash string, reset bool) (created bool, err error) {
	if name == "" {
		return false, errors.New("missing USERNAME")
	}
	if err := ValidUserName(name); err != nil {
		return false, err
	}
	err = u.update(func(lines []passwdLine) ([]passwdLine, error) {
		for i := range lines {
			if !lines[i].isUser || lines[i].name != name {
				continue
			}
			lines[i].passwordHash = hash
			if reset {
				lines[i].fields = nil
			}
			return lines, nil
		}
		uid, err := newUID(lines)
		if err != nil {
			return nil, err
		}
		created = true
		return append(lines, passwdLine{isUser: true, uid: uid, name: name, passwordHash: hash}), nil
	})
	return created, err
}

func (u *Users) update(fn func([]passwdLine) ([]passwdLine, error)) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	data, err := u.store.Load()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	lines, err := parsePasswd(data)
	if err != nil {
		return err
	}
	if lines, err = fn(lines); err != nil {
		return err
	}
	if err := u.store.Store(formatPasswd(lines)); err != nil {
		return err
	}
	u.size = -1
	return u.load()
}
