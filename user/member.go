package user

import "strings"

// MaxMemberSearch bounds the name search of Members, in characters.
const MaxMemberSearch = 100

var memberLikeEscaper = strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")

// StaffMember is a current member of a partner as its administrator sees it,
// with the partner-scoped roles the member holds.
type StaffMember struct {
	UserID int64    `json:"userId"`
	Name   string   `json:"name"`
	Email  string   `json:"email"`
	Roles  []string `json:"roles"`
}

// Member is a current member of a partner as a colleague picker shows it.
type Member struct {
	UserID int64  `json:"userId"`
	Name   string `json:"name"`
}
