package match

import "testing"

func TestRangeAffects(t *testing.T) {
	cases := []struct {
		rng, eco, version string
		want              bool
	}{
		{"< 2.2.26", "RubyGems", "2.2.25", true},
		{"< 2.2.26", "RubyGems", "2.2.26", false},
		{">= 3.0, < 3.1.24", "RubyGems", "3.0.9", true},
		{">= 3.0, < 3.1.24", "RubyGems", "3.1.24", false},
		{">= 3.0, < 3.1.24", "RubyGems", "2.9", false},
		{"< 2.2.26 || >= 3.0, < 3.1.24 || >= 3.2, < 3.2.9", "RubyGems", "3.2.8", true},
		{"< 2.2.26 || >= 3.0, < 3.1.24 || >= 3.2, < 3.2.9", "RubyGems", "3.1.30", false},
		{"<= 1.5.0", "npm", "1.5.0", true},
		{"<= 1.5.0", "npm", "1.5.1", false},
		{"> 1.0.0, <= 2.0.0", "npm", "1.0.0", false},
		{"= 4.17.20", "npm", "4.17.20", true},
		{"4.17.20", "npm", "4.17.21", false},
		{">= 0", "npm", "0.0.1", true},
		// RubyGems のプレリリース（"3.0.0.rc1" は 3.0.0 より前）
		{">= 3.0.0", "RubyGems", "3.0.0.rc1", false},
		// npm のプレリリース
		{"< 2.0.0", "npm", "2.0.0-beta.1", true},
	}
	for _, c := range cases {
		got, err := rangeAffects(c.rng, c.eco, c.version)
		if err != nil {
			t.Errorf("%q %s %s: %v", c.rng, c.eco, c.version, err)
			continue
		}
		if got != c.want {
			t.Errorf("rangeAffects(%q, %s, %s) = %v, want %v", c.rng, c.eco, c.version, got, c.want)
		}
	}
	if _, err := rangeAffects(">= , < 1", "npm", "1.0.0"); err == nil {
		t.Error("読めない範囲がエラーになりません")
	}
}
