package store

// Investigation report bodies — SQLite port of
// server/internal/store/report_builder.go.

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// BuildReportBody renders a real-data investigation report from live tables.
func (s *DB) BuildReportBody(ctx context.Context, kind string) (string, error) {
	var b strings.Builder
	line := func(format string, a ...any) { b.WriteString(fmt.Sprintf(format+"\n", a...)) }
	now := time.Now().UTC()

	line("AEGIS EDR — %s REPORT", strings.ToUpper(kind))
	line("generated %s (UTC)", now.Format("2006-01-02 15:04:05"))
	line(strings.Repeat("=", 60))
	line("")

	var total, online, isolated int
	var avgRisk float64
	if err := s.sql.QueryRowContext(ctx, `SELECT count(*),
		COALESCE(sum(CASE WHEN status='online' THEN 1 ELSE 0 END), 0),
		COALESCE(sum(CASE WHEN isolated=1 THEN 1 ELSE 0 END), 0),
		COALESCE(avg(risk), 0) FROM endpoints`).
		Scan(&total, &online, &isolated, &avgRisk); err != nil {
		return "", err
	}

	var detOpen, detCrit, detHigh, detClosed int
	if err := s.sql.QueryRowContext(ctx, `SELECT count(*),
		COALESCE(sum(CASE WHEN sev='critical' THEN 1 ELSE 0 END), 0),
		COALESCE(sum(CASE WHEN sev='high' THEN 1 ELSE 0 END), 0),
		COALESCE(sum(CASE WHEN status IN ('resolved','false_positive') THEN 1 ELSE 0 END), 0)
		FROM detections`).Scan(&detOpen, &detCrit, &detHigh, &detClosed); err != nil {
		return "", err
	}

	var incOpen, incTotal int
	if err := s.sql.QueryRowContext(ctx, `SELECT
		COALESCE(sum(CASE WHEN status IN ('open','investigating') THEN 1 ELSE 0 END), 0), count(*)
		FROM incidents`).Scan(&incOpen, &incTotal); err != nil {
		return "", err
	}

	var events24h int64
	if err := s.sql.QueryRowContext(ctx,
		`SELECT count(*) FROM events WHERE ts > ?`,
		FromTime(time.Now().Add(-24*time.Hour))).Scan(&events24h); err != nil {
		return "", err
	}

	switch kind {
	case "endpoints":
		line("1. Fleet inventory")
		line("   managed endpoints : %d (%d online, %d offline)", total, online, total-online)
		line("   isolated          : %d", isolated)
		line("   average risk      : %.1f / 100", avgRisk)
		line("")
		line("2. Deployment groups")
		rows, err := s.sql.QueryContext(ctx, `SELECT group_name, count(*),
			COALESCE(sum(CASE WHEN status='online' THEN 1 ELSE 0 END), 0),
			CAST(COALESCE(avg(risk), 0) AS INTEGER)
			FROM endpoints GROUP BY group_name ORDER BY 2 DESC`)
		if err != nil {
			return "", err
		}
		for rows.Next() {
			var g string
			var n, on, risk int
			if err := rows.Scan(&g, &n, &on, &risk); err != nil {
				rows.Close()
				return "", err
			}
			line("   %-20s %3d endpoints, %d online, avg risk %d", g, n, on, risk)
		}
		rows.Close()
		line("")
		line("3. Highest-risk endpoints")
		return s.topRiskSection(ctx, &b)

	case "detections":
		line("1. Detection summary")
		line("   open detections   : %d (%d critical, %d high)", detOpen, detCrit, detHigh)
		line("   closed            : %d", detClosed)
		line("   events (24h)      : %d", events24h)
		line("")
		line("2. Open detections by rule")
		rows, err := s.sql.QueryContext(ctx, `SELECT COALESCE(r.name, 'IOC match'), count(*), max(d.ts)
			FROM detections d LEFT JOIN rules r ON r.id = d.rule_id
			WHERE d.status IN ('new','in_progress') GROUP BY 1 ORDER BY 2 DESC LIMIT 10`)
		if err != nil {
			return "", err
		}
		for rows.Next() {
			var name, last string
			var n int
			if err := rows.Scan(&name, &n, &last); err != nil {
				rows.Close()
				return "", err
			}
			line("   %-42s %3d open (last %s)", name, n, last)
		}
		rows.Close()
		line("")
		line("3. Top affected endpoints")
		return s.topRiskSection(ctx, &b)

	case "incidents":
		line("1. Incident summary")
		line("   open / investigating : %d", incOpen)
		line("   total incidents      : %d", incTotal)
		line("")
		line("2. Open incidents")
		rows, err := s.sql.QueryContext(ctx, `SELECT title, sev, status, opened_at FROM incidents
			WHERE status IN ('open','investigating') ORDER BY opened_at DESC LIMIT 15`)
		if err != nil {
			return "", err
		}
		n := 0
		for rows.Next() {
			var title, sev, status, opened string
			if err := rows.Scan(&title, &sev, &status, &opened); err != nil {
				rows.Close()
				return "", err
			}
			line("   [%-8s] %-46s (%s, opened %s)", sev, title, status, opened)
			n++
		}
		rows.Close()
		if n == 0 {
			line("   (no open incidents)")
		}
		return b.String(), nil

	default: // posture
		line("1. Executive summary")
		line("   managed endpoints : %d (%d online)", total, online)
		line("   open detections   : %d (%d critical, %d high)", detOpen, detCrit, detHigh)
		line("   open incidents    : %d of %d total", incOpen, incTotal)
		line("   events (24h)      : %d", events24h)
		line("   average risk      : %.1f / 100", avgRisk)
		line("")
		line("2. Top affected endpoints")
		return s.topRiskSection(ctx, &b)
	}
}

func (s *DB) topRiskSection(ctx context.Context, b *strings.Builder) (string, error) {
	rows, err := s.sql.QueryContext(ctx,
		`SELECT hostname, risk, status FROM endpoints ORDER BY risk DESC, hostname LIMIT 5`)
	if err != nil {
		return "", err
	}
	n := 0
	for rows.Next() {
		var host, status string
		var risk int
		if err := rows.Scan(&host, &risk, &status); err != nil {
			rows.Close()
			return "", err
		}
		b.WriteString(fmt.Sprintf("   %-24s risk %3d (%s)\n", host, risk, status))
		n++
	}
	rows.Close()
	if n == 0 {
		b.WriteString("   (no endpoints)\n")
	}
	b.WriteString("\nAll figures are computed from live database tables.\n")
	return b.String(), nil
}
