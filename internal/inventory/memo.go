package inventory

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/gofika/polyctl/internal/platform"
)

// memoSchema is the table of what a login learned about what it covers and
// keeps between runs (the AWS accounts the profiles of the shared files
// reach, for example). It lives here and not in config.yaml: reads and
// parallel syncs write it, and config.yaml refuses concurrent writers.
// Rows are not part of any synced set: Replace leaves them alone, Purge
// (logout) and RenameProfile move or drop them with the account.
const memoSchema = `
CREATE TABLE IF NOT EXISTS login_memo (
  platform    TEXT    NOT NULL,
  profile     TEXT    NOT NULL,
  key         TEXT    NOT NULL,
  value       TEXT    NOT NULL,
  updated_at  INTEGER NOT NULL,
  PRIMARY KEY (platform, profile, key)
);
`

// GetMemo returns the value stored under key for an account and when it was
// written; ok is false when nothing is stored.
func (d *DB) GetMemo(ctx context.Context, p platform.ID, profile, key string) (value string, updated time.Time, ok bool, err error) {
	var upd int64
	err = d.sql.QueryRowContext(ctx, `SELECT value, updated_at FROM login_memo WHERE platform=? AND profile=? AND key=?`,
		string(p), profile, key).Scan(&value, &upd)
	if errors.Is(err, sql.ErrNoRows) {
		return "", time.Time{}, false, nil
	}
	if err != nil {
		return "", time.Time{}, false, err
	}
	return value, time.Unix(upd, 0), true, nil
}

// PutMemo stores value under key for an account, replacing what was there.
func (d *DB) PutMemo(ctx context.Context, p platform.ID, profile, key, value string) error {
	defer d.wrote()
	_, err := d.sql.ExecContext(ctx, `INSERT OR REPLACE INTO login_memo (platform, profile, key, value, updated_at) VALUES (?, ?, ?, ?, ?)`,
		string(p), profile, key, value, d.now().Unix())
	return err
}
