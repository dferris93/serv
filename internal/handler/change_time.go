package handler

import (
	"os"

	"serv/internal/security"
)

func sameChangeTime(a, b os.FileInfo) bool {
	return security.SameChangeTime(a, b)
}
