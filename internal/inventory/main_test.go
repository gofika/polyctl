package inventory_test

import (
	"os"
	"testing"

	"github.com/gofika/polyctl/internal/inventory/inventorytest"
)

// TestMain fails the run when a test leaves an inventory database open.
func TestMain(m *testing.M) { os.Exit(inventorytest.Main(m)) }
