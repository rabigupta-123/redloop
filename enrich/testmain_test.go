package enrich

import (
	"os"
	"testing"

	"github.com/rabigupta-123/redloop/db"
)

func TestMain(m *testing.M) {
	db.SuffixTestDatabase("enrich")
	os.Exit(m.Run())
}
