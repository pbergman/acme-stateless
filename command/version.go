package command

import (
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/alecthomas/kong"
)

//go:embed version.description.txt
var versionDescription string

// Optional ldflags overrides (e.g. -ldflags "-X https://github.com").
var (
	Version string
	Commit  string
	Date    string
)

type VersionCommand struct {
	JSON  bool `short:"j" xor:"format" help:"Output build metadata as machine-readable JSON."`
	Short bool `short:"s" xor:"format" help:"Print only the version string."`
}

type versionOutput struct {
	Version   string   `json:"version"`
	Commit    string   `json:"commit,omitempty"`
	Date      string   `json:"date,omitempty"`
	Dirty     bool     `json:"dirty,omitempty"`
	GoVersion string   `json:"go_version"`
	Platform  string   `json:"platform"`
	BuildTags []string `json:"build_tags,omitempty"`
}

func (c *VersionCommand) Help() string {
	return RenderDescription(versionDescription)
}

func (c *VersionCommand) Run(_ context.Context, _ *RuntimeContext) error {
	out := collectVersionInfo()

	if c.Short {
		_, err := fmt.Fprintln(os.Stdout, out.Version)
		return err
	}

	if c.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	fmt.Fprintf(os.Stdout, "Version:    %s\n", out.Version)
	if out.Commit != "" {
		commit := out.Commit
		if out.Dirty {
			commit += " (dirty)"
		}
		fmt.Fprintf(os.Stdout, "Commit:     %s\n", commit)
	}
	if out.Date != "" {
		fmt.Fprintf(os.Stdout, "Built:      %s\n", out.Date)
	}
	fmt.Fprintf(os.Stdout, "Go version: %s\n", out.GoVersion)
	fmt.Fprintf(os.Stdout, "Platform:   %s\n", out.Platform)
	if len(out.BuildTags) > 0 {
		fmt.Fprintf(os.Stdout, "Build tags: %s\n", strings.Join(out.BuildTags, ", "))
	}

	return nil
}

func collectVersionInfo() versionOutput {
	out := versionOutput{
		Version:   cmp.Or(Version, "dev"),
		Commit:    Commit,
		Date:      Date,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}

	info, ok := debug.ReadBuildInfo()
	if !ok {
		return out
	}

	if Version == "" && info.Main.Version != "" && info.Main.Version != "(devel)" {
		out.Version = info.Main.Version
	}

	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			if out.Commit == "" {
				out.Commit = setting.Value
			}
		case "vcs.time":
			if out.Date == "" {
				out.Date = setting.Value
			}
		case "vcs.modified":
			out.Dirty = setting.Value == "true"
		case "-tags":
			if setting.Value != "" {
				out.BuildTags = strings.Split(setting.Value, ",")
			}
		}
	}

	return out
}

var (
	_ kong.HelpProvider = (*VersionCommand)(nil)
)
