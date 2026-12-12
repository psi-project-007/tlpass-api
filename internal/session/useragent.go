package session

import "strings"

// ParseUserAgent turns a User-Agent header into a device (operating system) and a browser
// name for the sessions list. It only needs to be good enough for a person to recognise
// their own devices; unknown values become "Unknown".
func ParseUserAgent(ua string) (device, browser string) {
	return parseDevice(ua), parseBrowser(ua)
}

func parseDevice(ua string) string {
	switch {
	case strings.Contains(ua, "iPhone"):
		return "iPhone"
	case strings.Contains(ua, "iPad"):
		return "iPad"
	case strings.Contains(ua, "Android"):
		return "Android"
	case strings.Contains(ua, "Windows"):
		return "Windows"
	case strings.Contains(ua, "CrOS"):
		return "ChromeOS"
	case strings.Contains(ua, "Mac OS X") || strings.Contains(ua, "Macintosh"):
		return "Mac"
	case strings.Contains(ua, "Linux"):
		return "Linux"
	default:
		return "Unknown"
	}
}

// parseBrowser checks the specific tokens first: Edge and Opera also say Chrome, and
// Chrome also says Safari.
func parseBrowser(ua string) string {
	switch {
	case strings.Contains(ua, "Edg/") || strings.Contains(ua, "EdgA/") || strings.Contains(ua, "EdgiOS/"):
		return "Edge"
	case strings.Contains(ua, "OPR/") || strings.Contains(ua, "Opera"):
		return "Opera"
	case strings.Contains(ua, "Firefox/") || strings.Contains(ua, "FxiOS/"):
		return "Firefox"
	case strings.Contains(ua, "Chrome/") || strings.Contains(ua, "CriOS/") || strings.Contains(ua, "Chromium/"):
		return "Chrome"
	case strings.Contains(ua, "Safari/"):
		return "Safari"
	default:
		return "Unknown"
	}
}

// Location reads the approximate location Cloudflare adds in front of the API
// (cf-ipcity, cf-ipcountry). Without Cloudflare (until TPASS-14) it is empty.
func Location(headers map[string]string) string {
	get := func(name string) string {
		for k, v := range headers {
			if strings.EqualFold(k, name) {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	city, country := get("cf-ipcity"), get("cf-ipcountry")
	switch {
	case city != "" && country != "":
		return city + ", " + country
	case country != "" && country != "XX":
		return country
	default:
		return ""
	}
}
