package templates

import (
	"embed"
	"path"
)

//go:embed files/*.py
var templateFS embed.FS

// Template describes a built-in starter Python script bundled into the Go binary.
type Template struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Description      string `json:"description"`
	TriggerType      string `json:"trigger_type"`
	CronExpr         string `json:"cron_expr"`
	InputsSchemaJSON string `json:"inputs_schema_json"`
	Code             string `json:"code"`
}

var catalog = []struct {
	id          string
	name        string
	file        string
	description string
	trigger     string
	cronExpr    string
	inputsJSON  string
}{
	{
		id:          "uptime-monitor",
		name:        "uptime-monitor",
		file:        "uptime_monitor.py",
		description: "Checks website HTTP status & latency and writes an orch.summary() Markdown table.",
		trigger:     "cron",
		cronExpr:    "*/15 * * * *",
		inputsJSON:  `[{"name":"URL","label":"Target URL","type":"text","default":"https://example.com","required":true}]`,
	},
	{
		id:          "media-downloader",
		name:        "media-downloader",
		file:        "media_downloader.py",
		description: "Downloads a remote file with a live orch.progress() bar and registers it via orch.save_output().",
		trigger:     "manual",
		cronExpr:    "",
		inputsJSON:  `[{"name":"URL","label":"File URL","type":"text","default":"https://example.com","required":true},{"name":"FILENAME","label":"Output Filename","type":"text","default":"downloaded.html","required":true}]`,
	},
	{
		id:          "synthetic-csv-gen",
		name:        "synthetic-csv-gen",
		file:        "synthetic_csv_gen.py",
		description: "Generates synthetic CSV rows with live progress updates and summary metrics.",
		trigger:     "manual",
		cronExpr:    "",
		inputsJSON:  `[{"name":"ROWS","label":"Row Count","type":"number","default":"1000","required":true},{"name":"COLUMNS","label":"Column Count","type":"number","default":"5","required":true}]`,
	},
	{
		id:          "temp-cleaner",
		name:        "temp-cleaner",
		file:        "temp_cleaner.py",
		description: "Cleans old files in workspace temp/ — ideal for scheduled maintenance or On-Failure chaining.",
		trigger:     "cron",
		cronExpr:    "0 3 * * *",
		inputsJSON:  `[{"name":"MAX_AGE_HOURS","label":"Delete files older than (hours)","type":"number","default":"24","required":true}]`,
	},
}

// List returns all built-in starter templates with their embedded Python source code.
func List() []Template {
	out := make([]Template, 0, len(catalog))
	for _, c := range catalog {
		raw, _ := templateFS.ReadFile(path.Join("files", c.file))
		out = append(out, Template{
			ID:               c.id,
			Name:             c.name,
			Description:      c.description,
			TriggerType:      c.trigger,
			CronExpr:         c.cronExpr,
			InputsSchemaJSON: c.inputsJSON,
			Code:             string(raw),
		})
	}
	return out
}

// Get returns a single built-in starter template by ID.
func Get(id string) (Template, bool) {
	for _, t := range List() {
		if t.ID == id {
			return t, true
		}
	}
	return Template{}, false
}
