package facts

import "unicode"

// punctuationOrder is the order the Unicode root collation gives ASCII
// punctuation and symbols, all of which sort before digits, then letters.
const punctuationOrder = "\t\n\v\f\r _-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$"

// LocaleLess orders two strings the way JavaScript's localeCompare does in
// the root locale, closely enough for repository paths: punctuation and
// symbols first in their collation order, then digits, then letters with
// case ignored; only when every character ties does case decide, lower case
// first. GitGovern sorts its listed paths with localeCompare, and the facts
// must list them in the same order on both sides.
func LocaleLess(a, b string) bool {
	ra, rb := []rune(a), []rune(b)
	for i := 0; i < len(ra) && i < len(rb); i++ {
		if pa, pb := primary(ra[i]), primary(rb[i]); pa != pb {
			return pa < pb
		}
	}
	if len(ra) != len(rb) {
		return len(ra) < len(rb)
	}
	for i := range ra {
		if ta, tb := tertiary(ra[i]), tertiary(rb[i]); ta != tb {
			return ta < tb
		}
	}
	return a < b
}

func primary(r rune) int {
	for i, p := range punctuationOrder {
		if p == r {
			return i
		}
	}
	switch {
	case r >= '0' && r <= '9':
		return 100 + int(r-'0')
	case r < 128 && unicode.IsLetter(r):
		return 200 + int(unicode.ToLower(r)-'a')
	}
	return 1000 + int(unicode.ToLower(r))
}

// tertiary puts lower case before upper case.
func tertiary(r rune) int {
	if unicode.IsUpper(r) {
		return 1
	}
	return 0
}
