package admin

import (
	"html/template"
	"strings"
	"time"
)

var funcMap = template.FuncMap{
	"formatTime": func(t time.Time) string {
		return t.UTC().Format("2006-01-02 15:04 UTC")
	},
	"formatTimePtr": func(t *time.Time) string {
		if t == nil {
			return "never"
		}
		return t.UTC().Format("2006-01-02 15:04 UTC")
	},
	"joinPatterns": func(patterns []string) string {
		return strings.Join(patterns, "\n")
	},
	"isExpired": func(t *time.Time) bool {
		return t != nil && time.Now().After(*t)
	},
}

var indexTmpl = template.Must(template.New("index").Funcs(funcMap).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>JWT Proxy Admin</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
           background: #f5f5f5; color: #333; line-height: 1.5; }
    header { background: #1a1a2e; color: #fff; padding: 1rem 2rem;
             display: flex; align-items: center; gap: 1rem; }
    header h1 { font-size: 1.3rem; font-weight: 600; }
    header span { font-size: 0.8rem; opacity: 0.6; background: #fff2; padding: 2px 8px;
                  border-radius: 12px; }
    main { max-width: 1100px; margin: 2rem auto; padding: 0 1rem; }
    .grid { display: grid; grid-template-columns: 1fr 2fr; gap: 2rem; }
    .card { background: #fff; border-radius: 8px; padding: 1.5rem;
            box-shadow: 0 1px 3px rgba(0,0,0,.1); }
    .card h2 { font-size: 1rem; font-weight: 600; margin-bottom: 1.25rem;
               padding-bottom: .5rem; border-bottom: 1px solid #eee; }
    label { display: block; font-size: .85rem; font-weight: 500;
            color: #555; margin-bottom: .25rem; margin-top: .75rem; }
    label:first-of-type { margin-top: 0; }
    input[type=text], input[type=number], textarea, select {
      width: 100%; padding: .5rem .75rem; border: 1px solid #ddd;
      border-radius: 6px; font-size: .9rem; font-family: inherit; }
    input[type=text]:focus, input[type=number]:focus, textarea:focus, select:focus {
      outline: none; border-color: #4a90d9; box-shadow: 0 0 0 3px rgba(74,144,217,.15); }
    .expiry-row { display: flex; gap: .5rem; }
    .expiry-row input { flex: 1; width: auto; }
    .expiry-row select { flex: 0 0 8rem; width: auto; }
    textarea { resize: vertical; min-height: 100px; font-family: "SF Mono", Consolas, monospace;
               font-size: .8rem; }
    .hint { font-size: .75rem; color: #888; margin-top: .25rem; }
    .btn { display: inline-block; padding: .5rem 1.25rem; border: none; border-radius: 6px;
           font-size: .875rem; font-weight: 500; cursor: pointer; text-decoration: none; }
    .btn-primary { background: #4a90d9; color: #fff; }
    .btn-primary:hover { background: #357abd; }
    .btn-danger  { background: #e74c3c; color: #fff; }
    .btn-danger:hover { background: #c0392b; }
    .btn-ghost  { background: #f0f0f0; color: #555; }
    .btn-ghost:hover { background: #e0e0e0; }
    .btn-sm { padding: .3rem .75rem; font-size: .8rem; }
    .actions { display: flex; gap: .5rem; flex-wrap: wrap; }
    .mt { margin-top: 1rem; }
    .alert { padding: .75rem 1rem; border-radius: 6px; font-size: .875rem; margin-bottom: 1.5rem; }
    .alert-success { background: #d4edda; color: #155724; border: 1px solid #c3e6cb; }
    .alert-error   { background: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; }
    .jwt-box { margin-top: .75rem; background: #1a1a2e; color: #7ec8e3;
               padding: .75rem 1rem; border-radius: 6px; font-family: "SF Mono", Consolas, monospace;
               font-size: .75rem; word-break: break-all; white-space: pre-wrap; }
    .jwt-label { font-size: .8rem; font-weight: 600; color: #555; margin-top: .5rem; }
    table { width: 100%; border-collapse: collapse; font-size: .875rem; }
    th { text-align: left; padding: .5rem .75rem; background: #f8f8f8;
         font-size: .75rem; font-weight: 600; color: #666; text-transform: uppercase;
         letter-spacing: .03em; border-bottom: 2px solid #eee; }
    td { padding: .6rem .75rem; border-bottom: 1px solid #f0f0f0; vertical-align: top; }
    tr:last-child td { border-bottom: none; }
    tr:hover td { background: #fafafa; }
    .badge { display: inline-block; padding: .15rem .5rem; border-radius: 12px;
             font-size: .7rem; font-weight: 600; }
    .badge-active  { background: #d4edda; color: #155724; }
    .badge-expired { background: #fff3cd; color: #856404; }
    .badge-revoked { background: #f8d7da; color: #721c24; }
    .patterns { font-family: "SF Mono", Consolas, monospace; font-size: .75rem;
                color: #555; white-space: pre-wrap; }
    .empty { text-align: center; padding: 3rem 1rem; color: #aaa; font-size: .9rem; }
    @media (max-width: 700px) { .grid { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
<header>
  <h1>JWT Proxy Admin</h1>
  <span>localhost only</span>
</header>
<main>

{{if .Flash}}
<div class="alert alert-success">{{.Flash}}
  {{if .NewJWT}}
    <div class="jwt-label">Generated JWT (copy and store securely — shown once):</div>
    <div class="jwt-box">{{.NewJWT}}</div>
    <div class="hint" style="margin-top:.5rem">
      Use as: <code>http://user:&lt;jwt&gt;@proxy-host:8080</code>
    </div>
  {{end}}
</div>
{{end}}

{{if .Error}}
<div class="alert alert-error">{{.Error}}</div>
{{end}}

<div class="grid">
  <!-- Create form -->
  <div class="card">
    <h2>Create Token</h2>
    <form method="POST" action="/tokens">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <label for="name">Name</label>
      <input type="text" id="name" name="name" placeholder="e.g. ci-runner" required>

      <label for="expires_in">Expires in <span style="font-weight:400">(optional)</span></label>
      <div class="expiry-row">
        <input type="number" id="expires_in" name="expires_in" min="1" placeholder="e.g. 30">
        <select name="expires_unit">
          <option value="days">days</option>
          <option value="hours">hours</option>
          <option value="minutes">minutes</option>
          <option value="seconds">seconds</option>
        </select>
      </div>

      <label for="patterns">Allowed URL patterns <span style="font-weight:400;color:#c0392b">required</span></label>
      <textarea id="patterns" name="patterns" required
        placeholder="*.example.com&#10;api.service.com:443"></textarea>
      <div class="hint">
        One pattern per line. Supports <code>*</code> (any), <code>*.example.com</code> (subdomain),
        or <code>host:port</code>.
      </div>

      <div class="mt">
        <button type="submit" class="btn btn-primary">Generate JWT</button>
      </div>
    </form>
  </div>

  <!-- Token list -->
  <div class="card">
    <h2>Tokens ({{len .Tokens}})</h2>
    {{if .Tokens}}
    <table>
      <thead>
        <tr>
          <th>Name</th>
          <th>Status</th>
          <th>Expires</th>
          <th>Patterns</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody>
        {{range .Tokens}}
        <tr>
          <td><strong>{{.Name}}</strong><br>
            <span style="font-family:monospace;font-size:.7rem;color:#aaa">{{.ID}}</span>
          </td>
          <td>
            {{if .Revoked}}
              <span class="badge badge-revoked">revoked</span>
            {{else if isExpired .ExpiresAt}}
              <span class="badge badge-expired">expired</span>
            {{else}}
              <span class="badge badge-active">active</span>
            {{end}}
          </td>
          <td>{{formatTimePtr .ExpiresAt}}</td>
          <td>
            {{if .Patterns}}
              <span class="patterns">{{joinPatterns .Patterns}}</span>
            {{else}}
              <span style="color:#e74c3c;font-size:.8rem">deny all</span>
            {{end}}
          </td>
          <td>
            <div class="actions">
              {{if not .Revoked}}
              <form method="POST" action="/tokens/{{.ID}}/revoke"
                    onsubmit="return confirm('Revoke token {{.Name}}?')">
                <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
                <button class="btn btn-danger btn-sm">Revoke</button>
              </form>
              {{end}}
              <form method="POST" action="/tokens/{{.ID}}/delete"
                    onsubmit="return confirm('Permanently delete token {{.Name}}?')">
                <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
                <button class="btn btn-ghost btn-sm">Delete</button>
              </form>
            </div>
          </td>
        </tr>
        {{end}}
      </tbody>
    </table>
    {{else}}
    <div class="empty">No tokens yet. Create one on the left.</div>
    {{end}}
  </div>
</div>

</main>
</body>
</html>
`))
