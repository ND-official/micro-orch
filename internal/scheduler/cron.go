package scheduler

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	ErrInvalidCron = errors.New("scheduler: invalid 5-field cron expression")
	ErrNoNextRun   = errors.New("scheduler: no matching run time found within 4 years")
)

// CronSpec represents a parsed standard 5-field cron expression:
// minute (0-59), hour (0-23), day-of-month (1-31), month (1-12), day-of-week (0-6, 0=Sun).
type CronSpec struct {
	minutes [60]bool
	hours   [24]bool
	doms    [32]bool // 1..31
	months  [13]bool // 1..12
	dows    [7]bool  // 0..6 (Sun=0)
	domWild bool
	dowWild bool
}

// ParseCron parses a standard 5-field cron expression (supports *, */N, A, A-B, A-B/N, and comma lists).
func ParseCron(expr string) (*CronSpec, error) {
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return nil, fmt.Errorf("%w: expected 5 fields, got %d", ErrInvalidCron, len(fields))
	}

	spec := &CronSpec{
		domWild: fields[2] == "*",
		dowWild: fields[4] == "*",
	}

	if err := parseField(fields[0], 0, 59, spec.minutes[:]); err != nil {
		return nil, fmt.Errorf("%w (minute): %v", ErrInvalidCron, err)
	}
	if err := parseField(fields[1], 0, 23, spec.hours[:]); err != nil {
		return nil, fmt.Errorf("%w (hour): %v", ErrInvalidCron, err)
	}
	if err := parseField(fields[2], 1, 31, spec.doms[:]); err != nil {
		return nil, fmt.Errorf("%w (day-of-month): %v", ErrInvalidCron, err)
	}
	if err := parseField(fields[3], 1, 12, spec.months[:]); err != nil {
		return nil, fmt.Errorf("%w (month): %v", ErrInvalidCron, err)
	}

	// Day-of-week allows 0..7 where both 0 and 7 mean Sunday.
	var dowBuf [8]bool
	if err := parseField(fields[4], 0, 7, dowBuf[:]); err != nil {
		return nil, fmt.Errorf("%w (day-of-week): %v", ErrInvalidCron, err)
	}
	for i := 0; i < 7; i++ {
		spec.dows[i] = dowBuf[i]
	}
	if dowBuf[7] {
		spec.dows[0] = true
	}

	return spec, nil
}

// Next returns the earliest time strictly after `after` (at minute granularity) matching spec in loc.
func (c *CronSpec) Next(after time.Time, loc *time.Location) (time.Time, error) {
	if loc == nil {
		loc = time.UTC
	}
	// Start at the next whole minute in target timezone.
	t := after.In(loc).Truncate(time.Minute).Add(time.Minute)
	limit := t.AddDate(4, 0, 0)

	for t.Before(limit) {
		if !c.months[int(t.Month())] {
			// Advance to 1st of next month at 00:00.
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, loc)
			continue
		}
		if !c.matchDay(t) {
			// Advance to next day at 00:00.
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, loc)
			continue
		}
		if !c.hours[t.Hour()] {
			// Advance to next hour at :00.
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, loc)
			continue
		}
		if !c.minutes[t.Minute()] {
			t = t.Add(time.Minute)
			continue
		}
		return t, nil
	}
	return time.Time{}, ErrNoNextRun
}

func (c *CronSpec) matchDay(t time.Time) bool {
	domMatch := c.doms[t.Day()]
	dowMatch := c.dows[int(t.Weekday())]

	if c.domWild && c.dowWild {
		return true
	}
	if c.domWild {
		return dowMatch
	}
	if c.dowWild {
		return domMatch
	}
	// Standard cron semantics: if both DOM and DOW are restricted, either match triggers.
	return domMatch || dowMatch
}

// BuildAlarmCron converts phone-alarm-style UI selections (hour, minute, weekdays)
// into a standard 5-field cron expression. Empty days means every day (*).
func BuildAlarmCron(hour, minute int, days []time.Weekday) (string, error) {
	if hour < 0 || hour > 23 || minute < 0 || minute > 59 {
		return "", fmt.Errorf("%w: invalid alarm time %02d:%02d", ErrInvalidCron, hour, minute)
	}
	if len(days) == 0 || len(days) == 7 {
		return fmt.Sprintf("%d %d * * *", minute, hour), nil
	}

	seen := make(map[int]struct{}, len(days))
	nums := make([]int, 0, len(days))
	for _, d := range days {
		v := int(d)
		if v < 0 || v > 6 {
			return "", fmt.Errorf("%w: invalid weekday %d", ErrInvalidCron, v)
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			nums = append(nums, v)
		}
	}
	sort.Ints(nums)
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.Itoa(n)
	}
	return fmt.Sprintf("%d %d * * %s", minute, hour, strings.Join(parts, ",")), nil
}

func parseField(field string, minVal, maxVal int, target []bool) error {
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return errors.New("empty list item")
		}

		step := 1
		rangeStr := part
		if strings.Contains(part, "/") {
			pieces := strings.Split(part, "/")
			if len(pieces) != 2 {
				return fmt.Errorf("invalid step %q", part)
			}
			s, err := strconv.Atoi(pieces[1])
			if err != nil || s <= 0 {
				return fmt.Errorf("invalid step value %q", pieces[1])
			}
			step = s
			rangeStr = pieces[0]
		}

		var start, end int
		if rangeStr == "*" {
			start, end = minVal, maxVal
		} else if strings.Contains(rangeStr, "-") {
			bounds := strings.Split(rangeStr, "-")
			if len(bounds) != 2 {
				return fmt.Errorf("invalid range %q", rangeStr)
			}
			a, err1 := strconv.Atoi(bounds[0])
			b, err2 := strconv.Atoi(bounds[1])
			if err1 != nil || err2 != nil || a < minVal || b > maxVal || a > b {
				return fmt.Errorf("range out of bounds %q", rangeStr)
			}
			start, end = a, b
		} else {
			v, err := strconv.Atoi(rangeStr)
			if err != nil || v < minVal || v > maxVal {
				return fmt.Errorf("value out of bounds %q", rangeStr)
			}
			start = v
			if strings.Contains(part, "/") {
				end = maxVal
			} else {
				end = v
			}
		}

		for v := start; v <= end; v += step {
			target[v] = true
		}
	}
	return nil
}
