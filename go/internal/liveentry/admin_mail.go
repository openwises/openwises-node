package liveentry

import "database/sql"

// SendAdminMail mails every enabled administrator plus mail.Extra (the
// Cloudflare alert recipients); it returns how many mails went out.
func SendAdminMail(db *sql.DB, mail CFMail, subject, body string) int {
	if !mail.Ready || mail.Send == nil {
		return 0
	}
	return sendAdmins(db, mail, subject, body)
}
