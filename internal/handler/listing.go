package handler

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"serv/internal/logging"
	"serv/internal/security"
)

type dirEntry struct {
	Name      string
	Href      string
	Size      string
	ModTime   string
	IconClass string
}

type dirListingData struct {
	Title          string
	Path           string
	ParentHref     string
	HasParent      bool
	Entries        []dirEntry
	GeneratedAt    string
	UploadEnabled  bool
	ResumeMaxBytes int64
	LinkName       string
	SingleFileOnly bool
	ShowListing    bool
}

var dirListingTemplate = template.Must(template.New("dir-listing").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Title}}</title>
  <style>
    :root {
      --bg: #0c0f14;
      --window: #151922;
      --border: #272d39;
      --titlebar: linear-gradient(#1b212d, #141a24);
      --text: #e7ecf3;
      --muted: #9aa4b2;
      --row: #151a24;
      --row-alt: #121722;
      --row-hover: #1e2432;
      --link: #c6b0ff;
      --folder-top: #c9b6ff;
      --folder-bottom: #7a57c6;
      --file: #2a3140;
      --file-fold: #3b4356;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      font-family: "SF Pro Text", "Helvetica Neue", Helvetica, Arial, sans-serif;
      background: radial-gradient(circle at top, #1b2230 0%, #0c1016 55%, #07090d 100%);
      color: var(--text);
      min-height: 100vh;
      padding: 32px 18px 48px;
    }

    .window {
      max-width: 980px;
      margin: 0 auto;
      border-radius: 14px;
      background: var(--window);
      border: 1px solid var(--border);
      box-shadow: 0 24px 70px rgba(0, 0, 0, 0.45), 0 6px 18px rgba(0, 0, 0, 0.35);
      overflow: hidden;
    }

    .titlebar {
      height: 44px;
      padding: 0 16px;
      display: flex;
      align-items: center;
      border-bottom: 1px solid var(--border);
      background: var(--titlebar);
    }

    .titlebar .path {
      font-size: 13px;
      color: var(--muted);
      letter-spacing: 0.02em;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .toolbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 14px 18px;
      border-bottom: 1px solid var(--border);
      background: #121722;
    }

    .toolbar h1 {
      font-size: 18px;
      margin: 0;
      font-weight: 600;
    }

    .toolbar .meta {
      font-size: 12px;
      color: var(--muted);
    }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 14px;
    }

    thead th {
      text-align: left;
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.12em;
      color: var(--muted);
      padding: 10px 18px;
      border-bottom: 1px solid var(--border);
      background: #111622;
    }

    tbody tr {
      background: var(--row);
    }

    tbody tr:nth-child(even) {
      background: var(--row-alt);
    }

    tbody tr:hover {
      background: var(--row-hover);
    }

    tbody td {
      padding: 10px 18px;
      border-bottom: 1px solid #202636;
      vertical-align: middle;
    }

    .name-cell {
      display: flex;
      align-items: center;
      gap: 12px;
    }

    .icon {
      width: 18px;
      height: 14px;
      border-radius: 3px;
      background: linear-gradient(180deg, var(--folder-top) 0%, var(--folder-bottom) 100%);
      box-shadow: inset 0 -2px 0 rgba(0, 0, 0, 0.25);
      flex-shrink: 0;
    }

    .icon.file {
      width: 14px;
      height: 16px;
      border-radius: 2px;
      background: var(--file);
      position: relative;
      box-shadow: inset 0 -2px 0 rgba(0, 0, 0, 0.25);
    }

    .icon.file::after {
      content: "";
      position: absolute;
      top: 0;
      right: 0;
      border-top: 6px solid var(--file-fold);
      border-left: 6px solid transparent;
    }

    a {
      color: var(--text);
      text-decoration: none;
    }

    a:hover {
      color: var(--link);
    }

    .muted {
      color: var(--muted);
      font-size: 12px;
    }

    .upload-panel {
      padding: 16px 18px;
      border-bottom: 1px solid var(--border);
      background: #101522;
    }

    .upload-form {
      display: grid;
      gap: 10px;
    }

    .upload-zone {
      display: flex;
      flex-direction: column;
      gap: 6px;
      padding: 16px;
      border: 1px dashed #4a5672;
      border-radius: 10px;
      background: #0f1522;
      cursor: pointer;
      transition: border-color 120ms ease, background-color 120ms ease;
    }

    .upload-zone.dragging {
      border-color: #8eb5ff;
      background: #1a2234;
    }

    .upload-zone.uploading {
      opacity: 0.7;
      pointer-events: none;
    }

    .upload-zone strong {
      font-size: 14px;
      font-weight: 600;
    }

    .upload-zone span {
      color: var(--muted);
      font-size: 12px;
    }

    .upload-actions {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }

    .upload-input {
      max-width: 100%;
      color: var(--muted);
      font-size: 12px;
    }

    .upload-submit {
      border: 1px solid #3f4f72;
      border-radius: 7px;
      background: #1d2b45;
      color: #dce8ff;
      padding: 8px 12px;
      font-size: 13px;
      cursor: pointer;
    }

    .upload-submit[disabled] {
      opacity: 0.6;
      cursor: wait;
    }

    #upload-progress {
      width: 100%;
      accent-color: var(--link);
    }

    .upload-status {
      margin: 0;
    }

    .upload-results {
      margin: 0;
      padding-left: 18px;
      color: var(--muted);
      font-size: 12px;
      display: grid;
      gap: 4px;
    }

    .upload-results .ok {
      color: #82d4a5;
    }

    .upload-results .error {
      color: #ff9a9a;
    }

    @media (max-width: 640px) {
      body {
        padding: 18px 10px 32px;
      }

      .toolbar {
        flex-direction: column;
        align-items: flex-start;
        gap: 6px;
      }

      thead th:nth-child(2),
      thead th:nth-child(3),
      tbody td:nth-child(2),
      tbody td:nth-child(3) {
        display: none;
      }
    }
  </style>
</head>
<body>
  <div class="window">
    <div class="titlebar">
      <div class="path">{{.Path}}</div>
    </div>
    <div class="toolbar">
      <h1>{{.Title}}</h1>
      <div class="meta">Generated {{.GeneratedAt}}</div>
    </div>
    {{if .UploadEnabled}}
    <div class="upload-panel">
      <form id="upload-form" class="upload-form" method="post">
        <label id="upload-zone" class="upload-zone" for="upload-input">
          <strong>{{if .SingleFileOnly}}Drop one file to upload{{else}}Drop files to upload{{end}}</strong>
          <span>or choose {{if .SingleFileOnly}}a file{{else}}files{{end}} from disk</span>
        </label>
        <div class="upload-actions">
          <input id="upload-input" class="upload-input" type="file"{{if not .SingleFileOnly}} multiple{{end}}>
          <button id="upload-submit" class="upload-submit" type="submit" disabled>Upload</button>
        </div>
        <noscript>Enable JavaScript to upload files in your browser.</noscript>
        <progress id="upload-progress" aria-label="File upload progress" max="100" value="0" hidden></progress>
        <p id="upload-status" role="status" class="upload-status muted">No files selected.</p>
        <ul id="upload-results" class="upload-results"></ul>
      </form>
    </div>
    {{end}}
    {{if .ShowListing}}<table>
      <thead>
        <tr>
          <th>Name</th>
          <th>Modified</th>
          <th>Size</th>
        </tr>
      </thead>
      <tbody>
        {{if .HasParent}}
        <tr>
          <td>
            <div class="name-cell">
              <span class="icon"></span>
              <a href="{{.ParentHref}}">..</a>
            </div>
          </td>
          <td class="muted">Parent directory</td>
          <td class="muted">--</td>
        </tr>
        {{end}}
        {{range .Entries}}
        <tr>
          <td>
            <div class="name-cell">
              <span class="icon {{.IconClass}}"></span>
              <a href="{{.Href}}">{{.Name}}</a>
            </div>
          </td>
          <td class="muted">{{.ModTime}}</td>
          <td class="muted">{{.Size}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>{{end}}
  </div>
  {{if .UploadEnabled}}
  <script>
    (function () {
      var form = document.getElementById("upload-form");
      if (!form) {
        return;
      }

      var zone = document.getElementById("upload-zone");
      var input = document.getElementById("upload-input");
      var submit = document.getElementById("upload-submit");
      var status = document.getElementById("upload-status");
      var results = document.getElementById("upload-results");
      var progress = document.getElementById("upload-progress");
      submit.disabled = false;
      var selectionVersion = 0;

      function renderResults(files) {
        results.innerHTML = "";
        for (var i = 0; i < files.length; i++) {
          var item = files[i];
          var li = document.createElement("li");
          li.className = item.status === "uploaded" ? "ok" : "error";
          var message = item.name || "file";
          if (item.message) {
            message += ": " + item.message;
          } else if (item.status === "uploaded") {
            message += ": uploaded";
          }
          li.textContent = message;
          results.appendChild(li);
        }
      }

      function setSelectionMessage(files) {
        var count = files ? files.length : 0;
        if (count === 0) {
          status.textContent = "No files selected.";
          return;
        }
        status.textContent = count + " file(s) selected.";
      }

      function buildUploadURL(fileName) {
        {{if .LinkName}}
        return window.location.href;
        {{else}}
        var basePath = window.location.pathname;
        if (basePath.slice(-1) !== "/") {
          basePath += "/";
        }
        return window.location.origin + basePath + encodeURIComponent(fileName);
        {{end}}
      }

      async function sendFile(file) {
        var destination = {{if .LinkName}}{{.LinkName}}{{else}}file.name{{end}};
        var url = buildUploadURL(destination);
        var id = Array.from(crypto.getRandomValues(new Uint8Array(16)), function (byte) {
          return byte.toString(16).padStart(2, "0");
        }).join("");
        var headers = {"Serv-Upload-ID": id};
        var poll = new AbortController();
        var timer;
        function showProgress(received) {
          var percent = file.size ? Math.min(100, Math.floor(100 * received / file.size)) : 100;
          progress.value = percent;
          status.textContent = percent === 100
            ? file.name + " — waiting for server confirmation…"
            : file.name + " — " + percent + "% received";
        }
        async function checkProgress() {
          try {
            var response = await fetch(url, {
              method: "HEAD", headers: headers, redirect: "error", cache: "no-store", signal: poll.signal
            });
            if (response.status === 204 && !poll.signal.aborted) {
              showProgress(Number(response.headers.get("Serv-Upload-Received")));
            }
          } catch {
            // The POST determines success even if a progress update is unavailable.
          }
          if (!poll.signal.aborted && progress.value < 100) {
            timer = setTimeout(checkProgress, 500);
          }
        }

        async function postFile() {
          var options = {method: "POST", headers: {...headers, "Content-Type": "application/octet-stream"},
            {{if .LinkName}}referrerPolicy: "origin",{{end}}
            redirect: "error", body: file};
          {{if .ResumeMaxBytes}}
          var chunkSize = 4 * 1024 * 1024;
          if (file.size > chunkSize && file.size <= {{.ResumeMaxBytes}}) {
            var start = 0;
            while (start < file.size) {
              var end = Math.min(start + chunkSize, file.size);
              options.body = file.slice(start, end);
              options.headers["Content-Range"] = "bytes " + start + "-" + (end - 1) + "/" + file.size;
              var result;
              try {
                result = await fetch(url, options);
              } catch (error) {
                // A response can be lost after the server accepted a chunk.
                // Only retry a final chunk if it is known to be incomplete.
                var offset = null;
                for (var wait of [500, 1000, 2000]) {
                  await new Promise(function (resolve) { setTimeout(resolve, wait); });
                  try {
                    var state = await fetch(url, {method: "HEAD", headers: headers, redirect: "error", cache: "no-store"});
                    if (state.status === 404 && start === 0) {
                      offset = "0";
                      break;
                    }
                    if (state.status === 204 && !state.headers.get("Serv-Upload-Active")) {
                      offset = state.headers.get("Serv-Upload-Offset");
                      break;
                    }
                  } catch {}
                }
                if (offset === String(start)) {
                  result = await fetch(url, options);
                } else if (offset === String(end) && end < file.size) {
                  start = end;
                  showProgress(start);
                  continue;
                } else {
                  throw error;
                }
              }
              if (result.status === 201 && end !== file.size) {
                throw new Error("Premature upload confirmation");
              }
              if (result.status !== 204 || end === file.size) {
                return result;
              }
              if (result.headers.get("Serv-Upload-Offset") !== String(end)) {
                throw new Error("Unexpected resume offset");
              }
              start = end;
              showProgress(start);
            }
          }
          {{end}}
          return fetch(url, options);
        }

        progress.hidden = false;
        showProgress(0);
        if (file.size) {
          timer = setTimeout(checkProgress, 300);
        }
        try {
          var response = await postFile();
          var payload = await response.json().catch(function () { return null; });
          var result = payload && Array.isArray(payload.files) && payload.files.length === 1 && payload.files[0];
          var confirmed = result && result.status === "uploaded" && typeof result.name === "string" &&
            result.name.length > 0 && payload.uploaded === 1 && payload.failed === 0;
          {{if .ShowListing}}confirmed = confirmed && result.name === file.name;{{end}}
          if (response.status === 201 && confirmed) {
            progress.value = 100;
            return result;
          }
          var retryable = response.status === 503 && result && result.status === "error" &&
            result.name === destination && payload.uploaded === 0 && payload.failed === 1;
          if ((response.status >= 400 && response.status < 500) || retryable) {
            return {name: file.name, status: "error", message: result && result.message || "Upload failed (HTTP " + response.status + ")"};
          }
          // The server may have published the file before its confirmation was lost.
          return {name: file.name, status: "unconfirmed", message: "Storage unconfirmed (HTTP " + response.status + "). Check the destination before retrying."};
        } catch {
          return {name: file.name, status: "unconfirmed", message: "No confirmation received. Check the destination before retrying."};
        } finally {
          poll.abort();
          clearTimeout(timer);
        }
      }

      async function upload(files) {
        if (submit.disabled) {
          return;
        }
        var version = ++selectionVersion;
        if (!files || files.length === 0) {
          setSelectionMessage(files);
          return;
        }

        files = Array.from(files);
        {{if .SingleFileOnly}}
        if (files.length > 1) {
          results.textContent = "";
          progress.hidden = true;
          status.textContent = "{{if .LinkName}}This link accepts one file at a time.{{else}}Upload one file at a time when overwrites are enabled.{{end}}";
          return;
        }
        {{else if .ShowListing}}
        var names = new Set();
        for (var file of files) {
          if (names.has(file.name)) {
            results.textContent = "";
            progress.hidden = true;
            status.textContent = "Two selected files have the same name: " + file.name + ". Rename one and try again.";
            return;
          }
          names.add(file.name);
        }
        {{end}}
        submit.disabled = true;
        input.disabled = true;
        zone.classList.add("uploading");
        status.textContent = "Uploading 0/" + files.length + " file(s)...";
        results.innerHTML = "";

        try {
          var uploaded = 0;
          var failed = 0;
          var unconfirmed = 0;
          var fileResults = [];
          for (var file of files) {
            var result = await sendFile(file);
            fileResults.push(result);
            if (result.status === "uploaded") {
              uploaded++;
            } else if (result.status === "unconfirmed") {
              unconfirmed++;
            } else {
              failed++;
            }
          }

          progress.hidden = uploaded !== files.length;
          renderResults(fileResults);
          status.textContent = "Uploaded " + uploaded + ", failed " + failed + (unconfirmed ? ", unconfirmed " + unconfirmed : "") + ".";
          {{if not .LinkName}}
          if (uploaded === files.length) {
            setTimeout(function () {
              if (version === selectionVersion) {
                window.location.reload();
              }
            }, 600);
          }
          {{end}}
        } catch (err) {
          status.textContent = err.message || "Upload failed.";
        } finally {
          input.disabled = false;
          submit.disabled = false;
          zone.classList.remove("uploading");
        }
      }

      form.addEventListener("submit", function (event) {
        event.preventDefault();
        upload(input.files);
      });

      input.addEventListener("change", function () {
        selectionVersion++;
        progress.hidden = true;
        setSelectionMessage(input.files);
      });

      ["dragenter", "dragover"].forEach(function (eventName) {
        zone.addEventListener(eventName, function (event) {
          event.preventDefault();
          event.stopPropagation();
          zone.classList.add("dragging");
        });
      });

      ["dragleave", "drop"].forEach(function (eventName) {
        zone.addEventListener(eventName, function (event) {
          event.preventDefault();
          event.stopPropagation();
          zone.classList.remove("dragging");
        });
      });

      zone.addEventListener("drop", function (event) {
        upload(event.dataTransfer.files);
      });
    })();
  </script>
  {{end}}
</body>
</html>`))

func (h *Handler) serveDir(rw *logging.ResponseWriter, r *http.Request, opened *openedPath, relPath string, ac bool) {
	if !strings.HasSuffix(r.URL.Path, "/") {
		target := url.URL{Path: "/", RawQuery: r.URL.RawQuery}
		if relPath != "" {
			target.Path += relPath + "/"
		}
		http.Redirect(rw, r, target.String(), http.StatusMovedPermanently)
		h.logRequest(r, rw)
		return
	}
	if r.Method == http.MethodHead {
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		rw.WriteHeader(http.StatusOK)
		h.logRequest(r, rw)
		return
	}

	filters := h.EntryFilters
	if len(filters) == 0 {
		filters = security.DefaultEntryFilters()
	}
	hideListing := h.isOneTimeUploadDir(opened.fullPath)
	var listing []dirEntry
	if !hideListing {
		names, err := opened.file.Readdirnames(-1)
		if err != nil {
			h.logAndReturnError(rw, r, ac, "500 internal server error", http.StatusInternalServerError)
			return
		}
		listing = make([]dirEntry, 0, len(names))
		hardlinks := security.HardlinkDirectory{Dir: opened.resolvedRel}
		spellings := security.SpellingChecks{Context: r.Context()}
		if len(h.FilterGlobs) != 0 || slices.ContainsFunc(names, security.NeedsStoredSpelling) {
			spellings.UseListing(opened.resolvedRel, names)
		}
		for _, name := range names {
			entryRel := name
			if relPath != "" {
				entryRel = path.Join(relPath, name)
			}
			entryCtx := security.EntryContext{
				Tree:          h.Tree,
				RelPath:       entryRel,
				Name:          name,
				AllowDotFiles: h.AllowDotFiles,
				Sensitive:     h.Sensitive,
				FilterGlobs:   h.FilterGlobs,
				Hardlinks:     &hardlinks,
				Spellings:     &spellings,
			}
			if !security.ApplyEntryFilters(filters, &entryCtx) {
				continue
			}
			info, err := h.LstatResolved(path.Join(opened.resolvedRel, name))
			if err != nil {
				continue
			}
			if info.Mode().IsRegular() && info.Sys().(*syscall.Stat_t).Nlink > 1 &&
				h.pathInDirs(opened.fullPath, h.OneTimeDownloadDirs, true) {
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 && (len(h.OneTimeUploadDirs) != 0 || len(h.OneTimeDownloadDirs) != 0) {
				fullPath, resolved, _, err := h.resolveTransferPath(entryRel)
				if err != nil {
					continue
				}
				if h.isOneTimeUploadDir(fullPath) {
					target, err := h.StatResolved(resolved)
					if err != nil || !target.IsDir() {
						continue
					}
				}
			}
			href := path.Join(r.URL.EscapedPath(), url.PathEscape(name))
			iconClass := "file"
			size := formatBytes(info.Size())
			if info.IsDir() {
				name += "/"
				href += "/"
				iconClass = "dir"
				size = "--"
			}

			listing = append(listing, dirEntry{
				Name:      name,
				Href:      href,
				Size:      size,
				ModTime:   info.ModTime().Format("Jan 02, 2006 15:04"),
				IconClass: iconClass,
			})
		}
	}

	sort.Slice(listing, func(i, j int) bool {
		leftDir := strings.HasSuffix(listing[i].Name, "/")
		rightDir := strings.HasSuffix(listing[j].Name, "/")
		if leftDir != rightDir {
			return leftDir
		}
		left, right := strings.ToLower(listing[i].Name), strings.ToLower(listing[j].Name)
		if left == right {
			return listing[i].Name < listing[j].Name
		}
		return left < right
	})

	data := dirListingData{
		Title:          "Index of " + r.URL.Path,
		Path:           r.URL.Path,
		Entries:        listing,
		GeneratedAt:    time.Now().Format("Jan 02, 2006 15:04"),
		UploadEnabled:  h.UploadEnabled || hideListing,
		ResumeMaxBytes: h.resumeMaxBytes(),
		SingleFileOnly: h.UploadOverwrite && !hideListing,
		ShowListing:    !hideListing,
	}

	if r.URL.Path != "/" && !hideListing {
		parent := path.Dir(strings.TrimSuffix(r.URL.EscapedPath(), "/"))
		if parent == "." {
			parent = "/"
		}
		if !strings.HasSuffix(parent, "/") {
			parent += "/"
		}
		data.HasParent = true
		data.ParentHref = parent
	}

	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := dirListingTemplate.Execute(rw, data); err != nil {
		h.logAndReturnError(rw, r, ac, "500 internal server error", http.StatusInternalServerError)
		return
	}

	h.logRequest(r, rw)
}

// The upload link fixes the destination independently of the selected
// local filename. It never enumerates the parent or opens the destination.
func (h *Handler) serveLinkForm(w http.ResponseWriter, r *http.Request, target uploadTarget) {
	data := dirListingData{
		Title: "Upload as " + target.FileName, Path: r.URL.Path,
		GeneratedAt:   time.Now().Format("Jan 02, 2006 15:04"),
		UploadEnabled: true, ResumeMaxBytes: h.resumeMaxBytes(), SingleFileOnly: true, LinkName: target.FileName,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := dirListingTemplate.Execute(w, data); err != nil {
		http.Error(w, "500 internal server error", http.StatusInternalServerError)
	}
}

func formatBytes(size int64) string {
	if size < 1024 {
		return fmt.Sprintf("%d B", size)
	}

	units := []string{"KB", "MB", "GB", "TB", "PB"}
	value := float64(size)
	for _, unit := range units {
		value /= 1024
		if value < 1024 {
			if value < 10 {
				return fmt.Sprintf("%.1f %s", value, unit)
			}
			return fmt.Sprintf("%.0f %s", value, unit)
		}
	}

	return fmt.Sprintf("%.0f PB", value)
}
