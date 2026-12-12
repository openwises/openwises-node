package directory

import "database/sql"

// AccountsDB exposes the accounts store handle this directory was
// built over (round 5 seam): the admin page layer checks adapter
// identity the way Python checks `directory.a is accounts` — by the
// shared database handle.
func (d *Directory) AccountsDB() *sql.DB { return d.a.DB() }
