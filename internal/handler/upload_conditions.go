package handler

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"time"
)

var errPreconditionFailed = errors.New("upload precondition failed")

type uploadConditions struct {
	match, none []string
	unmodified  time.Time
}

func parseUploadConditions(header http.Header) (*uploadConditions, error) {
	if header.Values("If-Match") == nil && header.Values("If-None-Match") == nil && header.Values("If-Unmodified-Since") == nil {
		return nil, nil
	}
	match, err := parseTagList(header.Values("If-Match"))
	if err != nil {
		return nil, err
	}
	none, err := parseTagList(header.Values("If-None-Match"))
	if err != nil {
		return nil, err
	}
	if len(header.Values("If-Unmodified-Since")) > 1 {
		return nil, errors.New("ambiguous upload precondition date")
	}
	// HTTP ignores an invalid date and gives If-Match precedence over it.
	since, _ := http.ParseTime(header.Get("If-Unmodified-Since"))
	return &uploadConditions{match: match, none: none, unmodified: since}, nil
}

func parseTagList(values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	list := strings.Trim(strings.Join(values, ","), " \t")
	if list == "*" {
		return []string{"*"}, nil
	}
	malformed := errors.New("invalid entity tag list")
	var tags []string
	for list != "" {
		if list[0] == ',' {
			list = strings.Trim(list[1:], " \t")
			continue
		}
		value := strings.TrimPrefix(list, "W/")
		if len(value) < 2 || value[0] != '"' {
			return nil, malformed
		}
		// An opaque tag can contain a comma. Only a closing quote ends it.
		end := strings.IndexByte(value[1:], '"')
		if end < 0 {
			return nil, malformed
		}
		for _, c := range []byte(value[1 : end+1]) {
			if c < 0x21 || c == 0x7f {
				return nil, malformed
			}
		}
		consumed := len(list) - len(value) + end + 2
		tags = append(tags, list[:consumed])
		list = strings.Trim(list[consumed:], " \t")
		if list != "" && list[0] != ',' {
			return nil, malformed
		}
	}
	if len(tags) == 0 {
		return nil, malformed
	}
	return tags, nil
}

func (c *uploadConditions) needsTag() bool {
	return c != nil && (len(c.match) != 0 && c.match[0] != "*" || len(c.none) != 0 && c.none[0] != "*")
}

func (c *uploadConditions) check(info os.FileInfo, tag string) error {
	if c == nil {
		return nil
	}
	if len(c.match) != 0 {
		if info == nil || !matchesUploadTag(c.match, tag, false) {
			return errPreconditionFailed
		}
	} else if info != nil && !c.unmodified.IsZero() && info.ModTime().Truncate(time.Second).After(c.unmodified) {
		return errPreconditionFailed
	}
	if info != nil && matchesUploadTag(c.none, tag, true) {
		return errPreconditionFailed
	}
	return nil
}

func matchesUploadTag(tags []string, current string, weak bool) bool {
	for _, tag := range tags {
		if weak {
			tag = strings.TrimPrefix(tag, "W/")
		}
		if tag == "*" || tag == current {
			return true
		}
	}
	return false
}
