package ui

import (
	"embed"
	"encoding/json"
	"html/template"
	"io/fs"
	"net/http"
	"time"

	"fingerprint-lab/internal/report"
)

//go:embed templates/*.html static/*
var files embed.FS

func Templates() (*template.Template, error) {
	funcs := template.FuncMap{
		"localTime":       localTime,
		"toJSON":          toJSON,
		"safeJSON":        safeJSON,
		"issuesByCategory": issuesByCategory,
		"hasIssues":       hasIssues,
		"dict":            dict,
		"sub": func(a, b any) float64 { return toFloat(a) - toFloat(b) },
		"mul": func(a, b any) float64 { return toFloat(a) * toFloat(b) },
		"div": func(a, b any) float64 {
			bf := toFloat(b)
			if bf == 0 {
				return 0
			}
			return toFloat(a) / bf
		},
	}
	return template.New("ui").Funcs(funcs).ParseFS(files, "templates/*.html")
}

func StaticHandler() (http.Handler, error) {
	staticFS, err := fs.Sub(files, "static")
	if err != nil {
		return nil, err
	}
	return http.FileServer(http.FS(staticFS)), nil
}

func localTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Local().Format("Jan 2, 2006 15:04 MST")
}

func toFloat(v any) float64 {
	switch n := v.(type) {
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case float64:
		return n
	case float32:
		return float64(n)
	default:
		return 0
	}
}

func dict(args ...any) map[string]any {
	m := make(map[string]any, len(args)/2)
	for i := 0; i+1 < len(args); i += 2 {
		key, _ := args[i].(string)
		m[key] = args[i+1]
	}
	return m
}

func toJSON(v any) string {
	if v == nil {
		return ""
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return ""
	}
	return string(b)
}

func safeJSON(s string) template.JS {
	return template.JS(s)
}

func issuesByCategory(issues []report.Issue, category string) []report.Issue {
	var filtered []report.Issue
	for _, issue := range issues {
		if issue.Category == category {
			filtered = append(filtered, issue)
		}
	}
	return filtered
}

func hasIssues(issues []report.Issue, categories ...string) bool {
	for _, issue := range issues {
		for _, cat := range categories {
			if issue.Category == cat {
				return true
			}
		}
	}
	return false
}
