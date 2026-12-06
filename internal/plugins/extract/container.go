package extract

import (
	"archive/zip"
	"bytes"
	"io"
	"path"
	"strings"
)

// zipMember is one file listed in a ZIP attachment's central directory.
type zipMember struct {
	Name      string
	Size      uint64 // uncompressed, as the directory claims
	Encrypted bool
	Head      []byte // first bytes of the content, for type detection; nil when encrypted
}

const (
	maxZipMembers = 200
	zipHeadBytes  = 512
)

// zipFormats are ZIP-based formats whose members are their own structure
// (word/document.xml, META-INF/...), not files a user would open.
var zipFormats = map[string]bool{
	".docx": true, ".docm": true, ".dotx": true, ".dotm": true, ".xlsx": true, ".xlsm": true, ".xltx": true,
	".xltm": true, ".xlsb": true, ".xlam": true, ".pptx": true, ".pptm": true, ".potx": true, ".ppsx": true,
	".ppsm": true, ".odt": true, ".ods": true, ".odp": true, ".odg": true, ".jar": true, ".apk": true,
	".xpi": true, ".epub": true, ".vsdx": true, ".kmz": true, ".nupkg": true, ".whl": true, ".aar": true,
}

// listZip reads the central directory of a plain ZIP archive. Only the
// first zipHeadBytes of each unencrypted member are decompressed, so an
// archive bomb costs nothing: the size a member claims is reported, never
// produced.
func listZip(data []byte, name string) (members []zipMember, more bool) {
	if zipFormats[strings.ToLower(path.Ext(name))] {
		return nil, false
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, false
	}
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		if len(members) >= maxZipMembers {
			return members, true
		}
		m := zipMember{Name: f.Name, Size: f.UncompressedSize64, Encrypted: f.Flags&0x1 != 0}
		if !m.Encrypted {
			if rc, err := f.Open(); err == nil {
				m.Head, _ = io.ReadAll(io.LimitReader(rc, zipHeadBytes))
				rc.Close()
			}
		}
		members = append(members, m)
	}
	return members, false
}
