//go:build !slim

package embedded

import "embed"

//go:embed assets
var assetsFS embed.FS
