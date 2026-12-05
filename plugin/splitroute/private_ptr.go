package splitroute

import (
	"strconv"
	"strings"
)

func privatePTR(name string) bool {
	labels := strings.Split(strings.ToLower(strings.TrimSuffix(name, ".")), ".")
	if len(labels) != 6 || labels[4] != "in-addr" || labels[5] != "arpa" {
		return false
	}
	var octets [4]uint64
	for i := range octets {
		n, err := strconv.ParseUint(labels[3-i], 10, 8)
		if err != nil || strconv.FormatUint(n, 10) != labels[3-i] {
			return false
		}
		octets[i] = n
	}
	return octets[0] == 10 || octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31 || octets[0] == 192 && octets[1] == 168
}
