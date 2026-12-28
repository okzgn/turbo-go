/*
Turbo - An HTTP web server with a visual management interface.
Copyright (C) 2026 OKZGN

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please visit one of the following:
- https://okzgn.com/#contact
- https://okzgn.github.io/#contact
*/

package server

// Precompressed files: a site with "Z" on serves file.br or file.gz in the place of a file, to those that accept it.

import (
	"io"
	"mime"
	pathpkg "path"
	"strconv"
	"strings"

	"turbo/customNetHttp"
)

// acceptedEncodings returns which of "br" and "gzip" an Accept-Encoding accepts (RFC 9110, 12.5.3), the one with the
// higher q first; "" for one it doesn't. Without a q of its own, an encoding takes that of "*". An element that can't
// be read ("br;q=x") accepts nothing, and the others still count.
func acceptedEncodings(header []string) (first string, second string) {
	const unlisted = -1
	brotli, gzip, others := unlisted, unlisted, unlisted
	for _, line := range header {
		for line != "" {
			var element string
			element, line, _ = strings.Cut(line, ",")
			coding, parameters, _ := strings.Cut(element, ";")
			var listed *int
			switch strings.ToLower(strings.TrimSpace(coding)) {
			case "br":
				listed = &brotli
			case "gzip":
				listed = &gzip
			case "*":
				listed = &others
			default:
				continue
			}
			if quality := qualityThousandths(parameters); *listed == unlisted || quality < *listed {
				*listed = quality // Listed twice: the lower one
			}
		}
	}
	if brotli == unlisted {
		brotli = max(others, 0)
	}
	if gzip == unlisted {
		gzip = max(others, 0)
	}
	switch {
	case brotli > 0 && gzip > brotli:
		return "gzip", "br"
	case brotli > 0 && gzip > 0:
		return "br", "gzip"
	case brotli > 0:
		return "br", ""
	case gzip > 0:
		return "gzip", ""
	}
	return "", ""
}

// qualityThousandths reads the parameter of an element of Accept-Encoding, "q=" and a number from 0 to 1, in
// thousandths: 1000 without one, and 0, not accepted, for anything else.
func qualityThousandths(parameters string) int {
	parameters = strings.TrimSpace(parameters)
	if parameters == "" {
		return 1000
	}
	name, value, found := strings.Cut(parameters, "=")
	if name = strings.TrimSpace(name); !found || name != "q" && name != "Q" {
		return 0
	}
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 5 || value[0] != '0' && value[0] != '1' || len(value) > 1 && value[1] != '.' {
		return 0
	}
	quality, scale := int(value[0]-'0')*1000, 100
	for i := 2; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0
		}
		quality += int(value[i]-'0') * scale
		scale /= 10
	}
	if quality > 1000 {
		return 0
	}
	return quality
}

var precompressedSuffixes = map[string]string{"br": ".br", "gzip": ".gz"}

// servePrecompressed answers with the file.br or file.gz of the file opened, and reports whether it did. Either way the
// answer depends on Accept-Encoding.
//
// It doesn't for a request with Range, which is of the file as it is, for a site that runs "br" or "gz" with a
// preprocessor or sets Content-Encoding or ETag, nor for "/index.html" (serve). A variant that can't be opened or read
// is as one that isn't there. Its date isn't compared with the file's, as a deployment may write it first: whoever
// changes a file makes its variants again.
func (plan *servePlan) servePrecompressed(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request, opened *openedFileFS, filePath string) bool {
	header := responseWriter.Header()
	if !headerListHas(header.Values("Vary"), "Accept-Encoding") {
		header.Add("Vary", "Accept-Encoding")
	}
	if request.Method != customNetHttp.MethodGet && request.Method != customNetHttp.MethodHead || request.Header.Get("Range") != "" {
		return false
	}
	if plan.preprocessors["br"] != "" || plan.preprocessors["gz"] != "" || header.Get("Content-Encoding") != "" || header.Get("Etag") != "" {
		return false
	}
	if strings.HasSuffix(request.URL.Path, "/index.html") || opened.file == nil {
		return false
	}
	first, second := acceptedEncodings(request.Header["Accept-Encoding"])
	for _, encoding := range [2]string{first, second} {
		if encoding == "" {
			break
		}
		variant, info, err := openSiteFile(opened.root, rootName(filePath)+precompressedSuffixes[encoding])
		if err != nil {
			continue
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			variant.Close() // #nosec G104 -- read-only file
			continue
		}
		name := pathpkg.Base(filePath)
		if header.Get(contentTypeHeader) == "" && mime.TypeByExtension(pathpkg.Ext(name)) == "" {
			// The type is that of the file's content, not of the variant's. ReadAt doesn't move the file, which may
			// still be the one served.
			var start [512]byte
			read, err := opened.file.ReadAt(start[:], 0)
			if err != nil && err != io.EOF { // Its type isn't known
				variant.Close() // #nosec G104 -- read-only file
				return false
			}
			header.Set(contentTypeHeader, customNetHttp.DetectContentType(start[:read]))
		}
		header.Set("Content-Encoding", encoding)
		header.Set("Etag", `"`+strconv.FormatInt(info.ModTime().UnixNano(), 36)+"-"+strconv.FormatInt(info.Size(), 36)+"-"+encoding+`"`)
		file, asked := newFileResponse(responseWriter, request)
		customNetHttp.ServeContent(&variantResponse{fileResponse: file, length: info.Size()}, asked, name, info.ModTime(), variant)
		variant.Close() // #nosec G104 -- read-only file
		if file.unread() {
			for _, name := range [...]string{"Content-Encoding", "Etag", "Content-Length", "Last-Modified"} {
				header.Del(name)
			}
			continue
		}
		file.end(plan.root, filePath+precompressedSuffixes[encoding])
		return true
	}
	return false
}

// headerListHas reports whether a header that is a list has the element, in any capitals, or "*".
func headerListHas(lines []string, element string) bool {
	for _, line := range lines {
		for _, listed := range strings.Split(line, ",") {
			if listed = strings.TrimSpace(listed); strings.EqualFold(listed, element) || listed == "*" {
				return true
			}
		}
	}
	return false
}

// variantResponse is the response of a precompressed variant. ServeContent gives no Content-Length with a
// Content-Encoding, in case something compresses the answer on its way; this one already is. Ranges are served from the
// file as it is.
type variantResponse struct {
	*fileResponse
	length int64
}

func (response *variantResponse) WriteHeader(status int) {
	header := response.Header()
	header.Del("Accept-Ranges")
	if status == customNetHttp.StatusOK {
		header.Set("Content-Length", strconv.FormatInt(response.length, 10))
	}
	response.fileResponse.WriteHeader(status)
}
