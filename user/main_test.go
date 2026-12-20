package user

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/port"
	"github.com/nauticana/keel/schema"
)

func TestMain(m *testing.M) {
	schema.LoadTestConfig()
	m.Run()
}

// memStore is an in-memory stand-in for the account tables, driven by query name.
// Queries it does not model are recorded in calls and return no rows.
type memStore struct {
	users       map[int]bool      // existing user_account ids
	cutoffs     map[int]time.Time // tokens_valid_after
	holds       map[int]bool      // users with an unreleased legal hold
	deleted     map[int]bool
	partners    map[int][][]any // qListPartners rows per user
	accounts    map[int]*account
	links       map[string]int    // issuer|subject → user id
	grants      map[string]string // issuer|subject → provider_grant
	members     map[[2]int64]bool // {user, partner} with an open membership
	tokens      map[string]*refreshRow
	loginRow    []any                    // qUserByLogin row
	endedRoles  []int                    // users whose open role assignments were ended
	policies    map[int64]map[string]int // user_account_policy by partner; 0 = global
	networks    map[int64][]string       // partner_signin_network
	clock       time.Duration            // offset added to the wall clock
	calls       []string
	joins       [][]any                // qAddPartnerUser arguments
	history     [][]any                // qAddUserActivity arguments
	memberSince map[[2]int64]time.Time // {user, partner} → begda, for the membership-end queries
	failQuery   map[string]error
	roles       map[int]map[string]bool // open user_permission grants by user
	scoped      map[string]bool         // partner-scoped roles
	logChanges  bool                    // user_permission logs changes
	changeLog   *fakeChangeLog
	actionRows  map[string][]any // action_token rows by hash: id, user, partner, action, resource key, digest
	commits     int
	rollbacks   int
	nextID      int64
	devices     map[string]map[int]bool // device_token: token → user → is_active
	twofa       map[int]*twofaRow
}

// twofaRow is the 2FA part of a user_account row.
type twofaRow struct {
	secret, pending, codes string
	lastStep               int64
}

func newMemStore(userIDs ...int) *memStore {
	m := &memStore{users: map[int]bool{}, cutoffs: map[int]time.Time{}, holds: map[int]bool{}, deleted: map[int]bool{}, failQuery: map[string]error{},
		accounts: map[int]*account{}, links: map[string]int{}, grants: map[string]string{}, members: map[[2]int64]bool{}, tokens: map[string]*refreshRow{}, policies: map[int64]map[string]int{}, networks: map[int64][]string{},
		twofa: map[int]*twofaRow{}, roles: map[int]map[string]bool{}, devices: map[string]map[int]bool{}, scoped: map[string]bool{}, changeLog: &fakeChangeLog{}}
	for _, id := range userIDs {
		m.users[id] = true
	}
	return m
}

type refreshRow struct {
	user    int
	revoked bool
	started time.Time
	created time.Time
	method  string
	maxAge  any
	session int64
	agent   any
	ip      any
	device  any
	// second_factor_at as unix seconds
	secondFactor any
}

// now is the store clock; tests move it with clock.
func (m *memStore) now() time.Time { return time.Now().Add(m.clock) }

// account is a user_account row for the identity-linking queries.
type account struct {
	email, status string
	verifiedBy    string // email_verification_method; "" = never verified
}

// addAccount adds an account whose email was verified at registration.
func (m *memStore) addAccount(id int, email, status string) {
	m.users[id] = true
	m.accounts[id] = &account{email: email, status: status, verifiedBy: EmailVerifiedByRegistration}
}

func (m *memStore) userByEmail(email string) int {
	for id, a := range m.accounts {
		if a.email != "" && a.email == email {
			return id
		}
	}
	return 0
}

func (m *memStore) GenID() int64                   { m.nextID++; return m.nextID }
func (m *memStore) Commit(context.Context) error   { m.commits++; return nil }
func (m *memStore) Rollback(context.Context) error { m.rollbacks++; return nil }
func (m *memStore) QueryService(string, map[string]string) port.QueryService {
	return m
}

func (m *memStore) count(name string) int {
	n := 0
	for _, c := range m.calls {
		if c == name {
			n++
		}
	}
	return n
}

func (m *memStore) Query(_ context.Context, name string, args ...any) (*model.QueryResult, error) {
	m.calls = append(m.calls, name)
	if err := m.failQuery[name]; err != nil {
		return nil, err
	}
	out := &model.QueryResult{}
	switch name {
	case qInsertDeviceToken:
		token, user := args[0].(string), args[1].(int)
		if args[2] != user || args[4] != token {
			return nil, fmt.Errorf("device token arguments %v", args)
		}
		if m.devices[token] == nil {
			m.devices[token] = map[int]bool{}
		}
		for u := range m.devices[token] {
			m.devices[token][u] = false
		}
		m.devices[token][user] = true
	case qAddPartnerUser:
		m.joins = append(m.joins, args)
		m.members[[2]int64{int64(args[1].(int)), args[0].(int64)}] = true
	case qCurrentMembershipStart:
		if start, ok := m.memberSince[[2]int64{int64(args[1].(int)), args[0].(int64)}]; ok {
			out.Rows = [][]any{{start}}
		}
	case qMoveMembershipEnd:
		if start, ok := m.memberSince[[2]int64{int64(args[2].(int)), args[1].(int64)}]; ok && args[3] == start {
			out.Rows = [][]any{{args[1]}}
		}
	case qTokensValidAfter:
		if at, ok := m.cutoffs[args[0].(int)]; ok {
			out.Rows = [][]any{{at}}
		} else if m.users[args[0].(int)] {
			out.Rows = [][]any{{nil}}
		}
	case qRevokeAccessTokens:
		if m.users[args[0].(int)] {
			at := time.Now()
			m.cutoffs[args[0].(int)] = at
			out.Rows = [][]any{{at}}
		}
	case qLockUserAccount:
		if m.users[args[0].(int)] {
			out.Rows = [][]any{{int64(args[0].(int))}}
		}
	case qActiveLegalHold:
		if m.holds[args[0].(int)] {
			out.Rows = [][]any{{1}}
		}
	case qListPartners:
		out.Rows = m.partners[args[0].(int)]
	case qInsertRefreshToken:
		row := &refreshRow{user: args[0].(int), started: m.now(), created: m.now(), session: args[6].(int64), agent: args[7], ip: args[8], device: args[9], secondFactor: args[10]}
		if started, ok := args[3].(time.Time); ok {
			row.started = started
		}
		row.method, _ = args[4].(string)
		row.maxAge = args[5]
		m.tokens[args[1].(string)] = row
	case qDeviceSeen:
		prior, known := false, false
		for _, t := range m.tokens {
			if t.user == args[0].(int) {
				prior = true
				known = known || t.device == args[2]
			}
		}
		out.Rows = [][]any{{prior, known}}
	case qLiveSessions:
		for _, t := range m.tokens {
			if t.user == args[0].(int) && !t.revoked {
				var method any
				if t.method != "" {
					method = t.method
				}
				out.Rows = append(out.Rows, []any{t.session, t.agent, t.ip, method, t.started, t.created})
			}
		}
	case qRevokeSession:
		for _, t := range m.tokens {
			if t.user == args[0].(int) && t.session == args[1].(int64) && !t.revoked {
				t.revoked = true
				out.Rows = append(out.Rows, []any{t.session})
			}
		}
	case qRevokeSessionsOverCap:
		var live []*refreshRow
		for _, t := range m.tokens {
			if t.user == args[0].(int) && !t.revoked {
				live = append(live, t)
			}
		}
		slices.SortFunc(live, func(a, b *refreshRow) int { return cmp.Compare(b.session, a.session) })
		for i, t := range live {
			if i >= args[2].(int) {
				t.revoked = true
			}
		}
	case qSignInNetworks:
		var partner int64
		for k := range m.members {
			if k[0] == int64(args[0].(int)) {
				partner = k[1]
			}
		}
		for _, c := range m.networks[partner] {
			out.Rows = append(out.Rows, []any{c})
		}
	case qRevokeRefreshToken:
		if t := m.tokens[args[0].(string)]; t != nil {
			t.revoked = true
		}
	case qRevokeAllRefreshTokensForID:
		for _, t := range m.tokens {
			if t.user == args[0].(int) {
				t.revoked = true
			}
		}
	case qGetRefreshToken:
		if t := m.tokens[args[0].(string)]; t != nil && !t.revoked {
			var partner any
			for k := range m.members {
				if k[0] == int64(t.user) {
					partner = k[1]
				}
			}
			status := UserStatusActive
			if a := m.accounts[t.user]; a != nil {
				status = a.status
			}
			var method any
			if t.method != "" {
				method = t.method
			}
			age := int64(m.now().Sub(t.started) / time.Second)
			out.Rows = [][]any{{int64(t.user), "F", "L", "", status, false, partner, nil, nil, t.started, method, age, t.maxAge, t.session, t.device, t.secondFactor}}
		}
	case qEndMembership:
		k := [2]int64{int64(args[0].(int)), args[1].(int64)}
		if m.members[k] {
			delete(m.members, k)
			out.Rows = [][]any{{fmt.Sprintf("%d/%d/t", args[1], args[0]), fmt.Sprintf(`{"partner_id":%d,"user_id":%d,"endda":null}`, args[1], args[0]), fmt.Sprintf(`{"partner_id":%d,"user_id":%d,"endda":"t"}`, args[1], args[0])}}
		}
	case qUserByLogin, qUserByLoginEmail:
		if m.loginRow != nil {
			out.Rows = [][]any{m.loginRow}
		}
	case qEffectivePolicies, qUserPolicies:
		// The partner's row overrides the global one, per policy type.
		partner, _ := args[0].(int64)
		if name == qUserPolicies {
			for k := range m.members {
				if k[0] == int64(args[0].(int)) {
					partner = k[1]
				}
			}
		}
		effective := map[string]int{}
		maps.Copy(effective, m.policies[0])
		maps.Copy(effective, m.policies[partner])
		for policy, value := range effective {
			out.Rows = append(out.Rows, []any{policy, int32(value)})
		}
	case qEndPermissions:
		user := args[0].(int)
		m.endedRoles = append(m.endedRoles, user)
		for role := range m.roles[user] {
			out.Rows = append(out.Rows, []any{fmt.Sprintf("%d/%s/t", user, role), fmt.Sprintf(`{"user_id":%d,"role_id":%q,"endda":null}`, user, role), fmt.Sprintf(`{"user_id":%d,"role_id":%q,"endda":"t"}`, user, role)})
		}
		delete(m.roles, user)
	case qPartnerScopedRoles:
		n := int64(0)
		for _, r := range args[0].([]string) {
			if m.scoped[r] {
				n++
			}
		}
		out.Rows = [][]any{{n}}
	case "action_token_insert":
		m.nextID++
		if m.actionRows == nil {
			m.actionRows = map[string][]any{}
		}
		m.actionRows[args[0].(string)] = []any{m.nextID, args[1], args[2], args[3], args[4], args[5]}
	case "action_token_claim":
		if r, ok := m.actionRows[args[0].(string)]; ok && r[3] == args[1] && r[4] == args[2] && r[5] == args[3] {
			out.Rows = [][]any{r}
		}
	case qStaffRoleCheck:
		out.Rows = [][]any{{m.members[[2]int64{int64(args[1].(int)), args[0].(int64)}], m.scoped[args[2].(string)]}}
	case qLockStaffMembership:
		if m.members[[2]int64{int64(args[1].(int)), args[0].(int64)}] {
			out.Rows = [][]any{{int64(args[1].(int))}}
		}
	case qGrantStaffRole:
		user, role := args[0].(int), args[1].(string)
		if !m.roles[user][role] {
			if m.roles[user] == nil {
				m.roles[user] = map[string]bool{}
			}
			m.roles[user][role] = true
			out.Rows = [][]any{{fmt.Sprintf("%d/%s/t", user, role), fmt.Sprintf(`{"user_id":%d,"role_id":%q}`, user, role)}}
		}
	case qRevokeStaffRole:
		user, role := args[0].(int), args[1].(string)
		if m.roles[user][role] {
			delete(m.roles[user], role)
			out.Rows = [][]any{{fmt.Sprintf("%d/%s/t", user, role), fmt.Sprintf(`{"user_id":%d,"role_id":%q,"endda":null}`, user, role), fmt.Sprintf(`{"user_id":%d,"role_id":%q,"endda":"t"}`, user, role)}}
		}
	case qUserById:
		if m.users[args[0].(int)] {
			out.Rows = [][]any{{int64(args[0].(int)), "u", "F", "L", "", UserStatusActive, nil, nil, int16(0), nil, int64(0), nil, false}}
		}
	case qUserByExternalIdentity:
		if id, ok := m.links[fmt.Sprint(args[0], "|", args[1])]; ok {
			a := m.accounts[id]
			out.Rows = [][]any{{int64(id), "F", "L", a.email, nil, nil, a.status, int64(0), nil}}
		}
	case qUserIDByEmail:
		if id := m.userByEmail(args[0].(string)); id != 0 {
			var verifiedAt any
			if m.accounts[id].verifiedBy != "" {
				verifiedAt = time.Now()
			}
			out.Rows = [][]any{{int64(id), verifiedAt}}
		}
	case qMarkEmailVerified:
		if a := m.accounts[args[1].(int)]; a != nil && a.email != "" {
			a.verifiedBy = args[0].(string)
		}
	case qPartnerUserByEmail:
		if id := m.userByEmail(args[0].(string)); id != 0 {
			a := m.accounts[id]
			out.Rows = [][]any{{int64(id), "F", "L", a.email, a.status, nil, nil, int16(0), nil, nil, int64(0), nil}}
		}
	case qLinkExternalIdentity:
		k := fmt.Sprint(args[2], "|", args[3])
		for lk, uid := range m.links {
			if lk == k || (uid == args[0].(int) && strings.HasPrefix(lk, fmt.Sprint(args[2], "|"))) {
				return nil, &pgconn.PgError{Code: "23505"}
			}
		}
		m.links[k] = args[0].(int)
		if g, ok := args[4].(string); ok {
			m.grants[k] = g
		}
	case qStoreIdentityGrant:
		m.grants[fmt.Sprint(args[1], "|", args[2])] = args[0].(string)
	case qIdentityGrantsForUser:
		for k, uid := range m.links {
			if g := m.grants[k]; uid == args[0].(int) && g != "" {
				out.Rows = append(out.Rows, []any{strings.SplitN(k, "|", 2)[0], g})
			}
		}
	case qDeleteExternalIdentities:
		for k, uid := range m.links {
			if uid == args[0].(int) {
				delete(m.links, k)
				delete(m.grants, k)
			}
		}
	case qCreateSocialUser:
		email, _ := args[3].(string)
		if email != "" && m.userByEmail(email) != 0 {
			return nil, &pgconn.PgError{Code: "23505", ConstraintName: "user_account_email_uq"}
		}
		m.users[int(args[0].(int64))] = true
		m.accounts[int(args[0].(int64))] = &account{email: email, status: UserStatusActive}
	case qAnonymizeUserAccount:
		m.deleted[args[2].(int)] = true
		m.cutoffs[args[2].(int)] = time.Now()
	case qAddUserActivity:
		m.history = append(m.history, args)
	case qGet2FASecret:
		if f := m.twofa[args[0].(int)]; f != nil {
			out.Rows = [][]any{{f.secret, f.secret != "", f.codes, "u@example.com", UserStatusActive, int32(0), nil, f.lastStep, f.pending}}
		}
	case qSet2FAPending:
		m.twofa[args[1].(int)].pending = args[0].(string)
	case qActivate2FA:
		if f := m.twofa[args[2].(int)]; f.pending == args[3] {
			f.secret, f.pending, f.codes, f.lastStep = f.pending, "", args[0].(string), args[1].(int64)
			out.Rows = [][]any{{args[2]}}
		}
	case qSet2FALastStep:
		if f := m.twofa[args[1].(int)]; f.lastStep < args[0].(int64) {
			f.lastStep = args[0].(int64)
			out.Rows = [][]any{{args[1]}}
		}
	case qConsumeBackupCode:
		// As the database: rows come back only from a RETURNING statement.
		if f := m.twofa[args[2].(int)]; f.codes == args[3] {
			f.codes = args[1].(string)
			if strings.Contains(LocalUserQueries[name], "RETURNING") {
				out.Rows = [][]any{{args[2]}}
			}
		}
	case qDisable2FA:
		if f := m.twofa[args[0].(int)]; f != nil {
			*f = twofaRow{}
			out.Rows = [][]any{{UserStatusActive}}
		}
	case qRevokeOtherSessions:
		for _, t := range m.tokens {
			if t.user == args[0].(int) && t.session != args[1].(int64) {
				t.revoked = true
			}
		}
	case qMarkSecondFactor:
		for _, t := range m.tokens {
			if t.user == args[0].(int) && t.session == args[1].(int64) && !t.revoked {
				t.secondFactor = m.now().Unix()
				out.Rows = [][]any{{t.secondFactor}}
			}
		}
	case qSetAccountStatus:
		if a := m.accounts[args[2].(int)]; a != nil && (a.status == args[3] || a.status == args[4]) {
			a.status = args[0].(string)
			out.Rows = [][]any{{args[2]}}
		}
	}
	return out, nil
}

type memRepo struct {
	port.DatabaseRepository
	store *memStore
}

func (r memRepo) GetQueryService(context.Context, map[string]string) port.QueryService {
	return r.store
}
func (r memRepo) GetTableDefinition(name string) *model.TableDefinition {
	return &model.TableDefinition{TableName: name, LogChanges: r.store.logChanges}
}
func (r memRepo) ChangeLog() port.TableLogger { return r.store.changeLog }
func (r memRepo) BeginTx(context.Context, map[string]string) (port.TxQueryService, error) {
	return r.store, nil
}

func newLocalUserService(t *testing.T, store *memStore) *LocalUserService {
	t.Helper()
	s, err := NewLocalUserService(context.Background(), memRepo{store: store}, "test-secret", "test")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var errDatabaseDown = errors.New("database down")
