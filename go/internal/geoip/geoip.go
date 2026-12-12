// Package geoip maps an IP address to country and city for the admin
// installed-clients page ONLY (Kris 2026-11-29 exception): node public
// cities never come from IP and sign-in never depends on it.
//
// Source: the DB-IP "IP to City Lite" CSV (CC BY 4.0, monthly,
// https://db-ip.com/db/download/ip-to-city-lite), loaded into the table
// geoip_ranges (start/end as 32-hex-digit IPv6-mapped keys, compared as
// text) by Import; Lookup is one indexed range query. No outside lookup
// service per request, no new dependency.
package geoip

import (
	"bufio"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Schema is the additive DDL.
var Schema = []string{
	`CREATE TABLE IF NOT EXISTS geoip_ranges(ip_start TEXT PRIMARY KEY,ip_end TEXT NOT NULL,country TEXT NOT NULL DEFAULT '',city TEXT NOT NULL DEFAULT '')`,
	`CREATE TABLE IF NOT EXISTS geoip_meta(k TEXT PRIMARY KEY,v TEXT NOT NULL)`,
}

// Key is the 32-hex-digit form of ip (IPv4 as IPv4-mapped IPv6); "" if invalid.
func Key(ip string) string {
	p := net.ParseIP(strings.TrimSpace(ip))
	if p == nil {
		return ""
	}
	return hex.EncodeToString(p.To16())
}

// Lookup returns the country code and city of ip ("" when unknown).
func Lookup(ctx context.Context, db *sql.DB, ip string) (country, city string) {
	k := Key(ip)
	if k == "" {
		return "", ""
	}
	var end string
	if err := db.QueryRowContext(ctx, `SELECT ip_end,country,city FROM geoip_ranges WHERE ip_start<=? ORDER BY ip_start DESC LIMIT 1`, k).Scan(&end, &country, &city); err != nil {
		return "", ""
	}
	if end < k {
		return "", ""
	}
	return country, city
}

// Import replaces the table with the rows of a DB-IP city-lite CSV
// (gzip or plain): start,end,continent,country,region,city[,lat,lon].
// It loads into geoip_ranges_new and swaps only when every row loaded.
func Import(ctx context.Context, db *sql.DB, r io.Reader) (int, error) {
	br := bufio.NewReader(r)
	if head, _ := br.Peek(2); len(head) == 2 && head[0] == 0x1f && head[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return 0, err
		}
		defer gz.Close()
		br = bufio.NewReader(gz)
	}
	cr := csv.NewReader(br)
	cr.FieldsPerRecord = -1
	cr.ReuseRecord = true
	if _, err := db.ExecContext(ctx, `DROP TABLE IF EXISTS geoip_ranges_new`); err != nil {
		return 0, err
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE geoip_ranges_new(ip_start TEXT PRIMARY KEY,ip_end TEXT NOT NULL,country TEXT NOT NULL DEFAULT '',city TEXT NOT NULL DEFAULT '')`); err != nil {
		return 0, err
	}
	const batch = 200
	n := 0
	var args []any
	flush := func() error {
		if len(args) == 0 {
			return nil
		}
		q := `INSERT INTO geoip_ranges_new(ip_start,ip_end,country,city) VALUES` + strings.TrimSuffix(strings.Repeat("(?,?,?,?),", len(args)/4), ",") + ` ON CONFLICT(ip_start) DO NOTHING`
		_, err := db.ExecContext(ctx, q, args...)
		args = args[:0]
		return err
	}
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return n, err
		}
		if len(rec) < 6 {
			continue
		}
		s, e := Key(rec[0]), Key(rec[1])
		if s == "" || e == "" {
			continue
		}
		args = append(args, s, e, strings.ToUpper(strings.TrimSpace(rec[3])), strings.TrimSpace(rec[5]))
		n++
		if len(args) >= batch*4 {
			if err := flush(); err != nil {
				return n, err
			}
		}
	}
	if err := flush(); err != nil {
		return n, err
	}
	if n < 1000 {
		return n, fmt.Errorf("geoip: only %d rows, keeping the old table", n)
	}
	for _, q := range []string{`DROP TABLE IF EXISTS geoip_ranges`, `ALTER TABLE geoip_ranges_new RENAME TO geoip_ranges`} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			return n, err
		}
	}
	_, err := db.ExecContext(ctx, `INSERT INTO geoip_meta(k,v) VALUES('loaded',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, time.Now().UTC().Format("2006-01"))
	return n, err
}

// Loaded is the month (YYYY-MM) of the loaded database, "" when none.
func Loaded(ctx context.Context, db *sql.DB) string {
	var v string
	_ = db.QueryRowContext(ctx, `SELECT v FROM geoip_meta WHERE k='loaded'`).Scan(&v)
	return v
}

// Refresh downloads this month's DB-IP city-lite CSV and imports it when
// the loaded copy is older than this month (the worker calls it daily).
func Refresh(ctx context.Context, db *sql.DB, client *http.Client, now time.Time) (int, error) {
	month := now.UTC().Format("2006-01")
	if Loaded(ctx, db) == month {
		return 0, nil
	}
	url := "https://download.db-ip.com/free/dbip-city-lite-" + month + ".csv.gz"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "OpenWises-geoip/1")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, errors.New("geoip: download " + resp.Status)
	}
	return Import(ctx, db, resp.Body)
}
