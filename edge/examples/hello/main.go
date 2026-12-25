package main

import (
	"encoding/json"
	"strings"

	"github.com/slashguard/knubase-go/edge"
)

type helloRequest struct {
	Action  string `json:"action"`
	Message string `json:"message,omitempty"`
	Name    string `json:"name,omitempty"`
	Query   string `json:"query,omitempty"`
	URL     string `json:"url,omitempty"`
	Method  string `json:"method,omitempty"`
	Body    string `json:"body,omitempty"`
}

func main() {
	edge.Serve(func(req edge.Request) edge.Response {
		var in helloRequest
		if len(req.Body) > 0 && strings.TrimSpace(string(req.Body)) != "null" {
			if err := json.Unmarshal(req.Body, &in); err != nil {
				edge.Log("error", "invalid request body: "+err.Error())
				return edge.JSON(400, map[string]any{
					"ok":    false,
					"error": "invalid request body: " + err.Error(),
				})
			}
		}

		action := strings.TrimSpace(in.Action)
		if action == "" {
			action = "echo"
		}

		switch action {
		case "echo":
			edge.Log("info", "hello-edge echo: "+in.Message)
			return edge.JSON(200, map[string]any{
				"ok":      true,
				"action":  "echo",
				"method":  req.Method,
				"path":    req.Path,
				"message": in.Message,
			})

		case "secret":
			edge.Log("info", "hello-edge secret lookup: "+in.Name)
			val, err := edge.Secret(in.Name)
			if err != nil {
				edge.Log("warn", "hello-edge secret denied: "+err.Error())
				return edge.JSON(404, map[string]any{
					"ok":     false,
					"action": "secret",
					"name":   in.Name,
					"error":  err.Error(),
				})
			}
			return edge.JSON(200, map[string]any{
				"ok":     true,
				"action": "secret",
				"name":   in.Name,
				"value":  val,
			})

		case "sql":
			edge.Log("info", "hello-edge sql query")
			res, err := edge.SQL(in.Query)
			if err != nil {
				edge.Log("warn", "hello-edge sql blocked: "+err.Error())
				return edge.JSON(403, map[string]any{
					"ok":     false,
					"action": "sql",
					"error":  err.Error(),
				})
			}
			return edge.JSON(200, map[string]any{
				"ok":      true,
				"action":  "sql",
				"columns": res.Columns,
				"rows":    res.Rows,
			})

		case "ssrf_probe":
			targetURL := strings.TrimSpace(in.URL)
			if targetURL == "" {
				targetURL = "http://127.0.0.1/secret"
			}
			method := strings.TrimSpace(in.Method)
			if method == "" {
				method = "GET"
			}
			edge.Log("info", "hello-edge ssrf_probe: "+targetURL)
			res, err := edge.Fetch(method, targetURL, in.Body)
			if err != nil {
				edge.Log("warn", "hello-edge ssrf_probe blocked: "+err.Error())
				return edge.JSON(403, map[string]any{
					"ok":     false,
					"action": "ssrf_probe",
					"url":    targetURL,
					"error":  err.Error(),
				})
			}
			return edge.JSON(200, map[string]any{
				"ok":     true,
				"action": "ssrf_probe",
				"url":    targetURL,
				"status": res.Status,
				"body":   res.Body,
			})

		case "infinite_loop":
			edge.Log("info", "hello-edge entering infinite_loop")
			var spin uint64
			for {
				spin++
			}

		default:
			edge.Log("warn", "hello-edge unknown action: "+action)
			return edge.JSON(400, map[string]any{
				"ok":    false,
				"error": "unknown action: " + action,
			})
		}
	})
}
