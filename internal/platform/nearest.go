package platform

// Nearest is the name of names that word was most likely meant to be: the
// one that differs from it by one letter in every three at most and by no
// more than two. "" for none; the first one when several are as near.
func Nearest(word string, names []string) string {
	best, near := 3, ""
	for _, n := range names {
		if d := EditDistance(word, n); d < best && d*3 <= len(n) {
			best, near = d, n
		}
	}
	return near
}

// EditDistance counts the letters to insert, delete, replace or swap with
// their neighbour that turn a into b.
func EditDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	rows := make([][]int, len(ra)+1)
	for i := range rows {
		rows[i] = make([]int, len(rb)+1)
		rows[i][0] = i
	}
	for j := range rows[0] {
		rows[0][j] = j
	}
	for i := 1; i <= len(ra); i++ {
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			v := min(rows[i-1][j]+1, rows[i][j-1]+1, rows[i-1][j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				v = min(v, rows[i-2][j-2]+1)
			}
			rows[i][j] = v
		}
	}
	return rows[len(ra)][len(rb)]
}
