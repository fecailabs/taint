package banner

const art = `
  _        _       _
 | |_ __ _(_)_ __ | |_
 | __/ _` + "`" + ` | | '_ \| __|
 | || (_| | | | | | |_
  \__\__,_|_|_| |_|\__|
`

func Render(version string, color bool) string {
	tag := "        github.com/fecailabs  v" + version
	if color {
		return "\x1b[35m" + art + "\x1b[0m\x1b[90m" + tag + "\x1b[0m\n"
	}
	return art + tag + "\n"
}
