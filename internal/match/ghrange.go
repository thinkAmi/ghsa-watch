package match

import (
	"fmt"
	"strings"

	"github.com/google/osv-scalibr/semantic"
)

// rangeAffects は、リポジトリ advisory の影響範囲（vulnerable_version_range）に version が入るかを返す（設計 §8.1）。
//
// 範囲は GitHub の形式（">= 1.0, < 1.2.3"、"<= 2.0"、"= 1.5.0" など）で、カンマは「かつ」。
// 1 つのパッケージに複数の範囲があるときは " || "（「または」）でつないである。
// 境界は自前で読み、バージョンの比較には osv-scalibr の semantic を使う。
func rangeAffects(rng, ecosystem, version string) (bool, error) {
	v, err := semantic.Parse(version, ecosystem)
	if err != nil {
		return false, fmt.Errorf("バージョン %q を読めません: %w", version, err)
	}
	for _, alt := range strings.Split(rng, "||") {
		alt = strings.TrimSpace(alt)
		if alt == "" {
			continue
		}
		ok, err := conjunctionAffects(alt, v)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

func conjunctionAffects(alt string, v semantic.Version) (bool, error) {
	for _, c := range strings.Split(alt, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		op, bound := splitOp(c)
		if bound == "" {
			return false, fmt.Errorf("影響範囲を読めません: %q", c)
		}
		cmp, err := v.CompareStr(bound)
		if err != nil {
			return false, fmt.Errorf("影響範囲の境界 %q を読めません: %w", bound, err)
		}
		var ok bool
		switch op {
		case ">=":
			ok = cmp >= 0
		case ">":
			ok = cmp > 0
		case "<=":
			ok = cmp <= 0
		case "<":
			ok = cmp < 0
		case "=", "==":
			ok = cmp == 0
		case "!=":
			ok = cmp != 0
		default:
			return false, fmt.Errorf("影響範囲の演算子 %q に対応していません", op)
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

// splitOp は ">= 1.2.3" を (">=", "1.2.3") に分ける。演算子がなければ "=" とみなす。
func splitOp(c string) (op, bound string) {
	for _, o := range []string{">=", "<=", "==", "!=", ">", "<", "="} {
		if rest, ok := strings.CutPrefix(c, o); ok {
			return o, strings.TrimSpace(rest)
		}
	}
	return "=", c
}
