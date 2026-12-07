// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package config_test

import (
	"context"
	"encoding/json"
	"os"
	"path"
	"testing"

	"github.com/google/go-github/v92/github"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"gopkg.in/yaml.v3"

	"github.com/cilium/ariane/internal/config"
	"github.com/cilium/ariane/internal/log"
)

func Test_CheckForTrigger(t *testing.T) {
	logger := zerolog.New(os.Stdout)
	ctx := log.WithLogger(context.Background(), &logger)
	cases := []struct {
		config            config.ArianeConfig
		comment           string
		expectedSubmatch  []string
		expectedWorkflows []string
		expectedDependsOn []string
	}{
		{
			config: config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/cute": {Workflows: []string{"cte.yaml"}},
				},
			},
			comment:           "/cute",
			expectedSubmatch:  []string{"/cute"},
			expectedWorkflows: []string{"cte.yaml"},
		},
		{
			config: config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/cute": {Workflows: []string{"cte.yaml"}},
				},
			},
			comment: "/cute cilium/cute-nationwide",
		},
		{
			config: config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/cute (.+)": {Workflows: []string{"cte.yaml"}},
				},
			},
			comment:           "/cute {\"repo\":\"zerohash\"}",
			expectedSubmatch:  []string{"/cute {\"repo\":\"zerohash\"}", "{\"repo\":\"zerohash\"}"},
			expectedWorkflows: []string{"cte.yaml"},
		},
		{
			config: config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					`\invalid-reg-exp`: {Workflows: []string{"invalid.yaml"}},
				},
			},
			comment: "/test invalid regex",
		},
		{
			config: config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/test":   {Workflows: []string{"test.yaml"}},
					"/deploy": {Workflows: []string{"deploy.yaml"}, DependsOn: []string{"/test"}},
				},
			},
			comment:           "/deploy",
			expectedSubmatch:  []string{"/deploy"},
			expectedDependsOn: []string{"/test"},
			expectedWorkflows: []string{"deploy.yaml"},
		},
		{
			config: config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/test":   {Workflows: []string{"test.yaml"}},
					"/deploy": {Workflows: []string{"deploy.yaml"}, DependsOn: []string{"/test"}},
				},
			},
			comment:           "/deploy",
			expectedSubmatch:  []string{"/deploy"},
			expectedDependsOn: []string{"/test"},
			expectedWorkflows: []string{"deploy.yaml"},
		},
	}
	for i, tt := range cases {
		actualSubmatch, actualWorkflows, actualDependsOn := tt.config.CheckForTrigger(ctx, tt.comment)

		assert.Equal(t, tt.expectedSubmatch, actualSubmatch, "for index: %v", i)
		assert.Equal(t, tt.expectedWorkflows, actualWorkflows, "for index: %v", i)
		assert.Equal(t, tt.expectedDependsOn, actualDependsOn, "for index: %v", i)
	}
}

// MatchTrigger reports which trigger a comment requests, which callers that hold a
// trigger phrase of their own need in order to confirm the two agree.
func Test_MatchTrigger(t *testing.T) {
	logger := zerolog.New(os.Stdout)
	ctx := log.WithLogger(context.Background(), &logger)
	arianeConfig := config.ArianeConfig{
		Triggers: map[string]config.TriggerConfig{
			`/test`:           {Workflows: []string{"test.yaml"}, DependsOn: []string{"/dependency"}},
			`/test-foo( .*)?`: {Workflows: []string{"test-foo.yaml"}},
			`/dependency`:     {Workflows: []string{"dependency.yaml"}},
		},
	}

	cases := []struct {
		comment          string
		expectedPhrase   string
		expectedSubmatch []string
	}{
		// A phrase that is a prefix of another must not claim the longer command.
		{comment: "/test", expectedPhrase: `/test`, expectedSubmatch: []string{"/test"}},
		{comment: "/test-foo", expectedPhrase: `/test-foo( .*)?`, expectedSubmatch: []string{"/test-foo", ""}},
		{comment: "/test-foo bar", expectedPhrase: `/test-foo( .*)?`, expectedSubmatch: []string{"/test-foo bar", " bar"}},
		// The regex is anchored: a comment merely containing a command requests nothing.
		{comment: "please /test once this is green"},
	}
	for _, tt := range cases {
		phrase, submatch, trigger, ok := arianeConfig.MatchTrigger(ctx, tt.comment)

		assert.Equal(t, tt.expectedPhrase != "", ok, "for comment: %q", tt.comment)
		assert.Equal(t, tt.expectedPhrase, phrase, "for comment: %q", tt.comment)
		assert.Equal(t, tt.expectedSubmatch, submatch, "for comment: %q", tt.comment)
		assert.Equal(t, arianeConfig.Triggers[tt.expectedPhrase], trigger, "for comment: %q", tt.comment)
	}
}

func TestShouldIgnorePath(t *testing.T) {
	cases := []struct {
		name        string
		patterns    []string
		filePath    string
		wantIgnored bool
		wantErr     error
	}{
		{
			name:     "no patterns",
			filePath: "docs/guide.md",
		},
		{
			name:        "matching glob",
			patterns:    []string{"docs/*.md"},
			filePath:    "docs/guide.md",
			wantIgnored: true,
		},
		{
			name:     "wildcard does not cross directories",
			patterns: []string{"docs/*.md"},
			filePath: "docs/setup/guide.md",
		},
		{
			name:        "later nonmatching pattern preserves an ignore",
			patterns:    []string{"docs/*.md", "*.txt"},
			filePath:    "docs/guide.md",
			wantIgnored: true,
		},
		{
			name:     "matching negation restores a path",
			patterns: []string{"docs/*.md", "!docs/guide.md"},
			filePath: "docs/guide.md",
		},
		{
			name:        "nonmatching negation preserves an ignore",
			patterns:    []string{"docs/*.md", "!docs/guide.md"},
			filePath:    "docs/reference.md",
			wantIgnored: true,
		},
		{
			name:     "negation alone leaves a path unignored",
			patterns: []string{"!docs/guide.md"},
			filePath: "docs/guide.md",
		},
		{
			name:        "later matching pattern ignores a restored path again",
			patterns:    []string{"docs/*.md", "!docs/*.md", "docs/guide.md"},
			filePath:    "docs/guide.md",
			wantIgnored: true,
		},
		{
			name:        "double star matches across directories",
			patterns:    []string{"**/*.md"},
			filePath:    "heavily/nested/guide/guide.md",
			wantIgnored: true,
		},
		{
			name:        "double star matches across directories, but not if a later pattern restores it",
			patterns:    []string{"**/*.md", "!docs/guide.md"},
			filePath:    "docs/guide.md",
			wantIgnored: false,
		},
		{
			name:     "invalid glob",
			patterns: []string{"docs/*.md", "["},
			filePath: "docs/guide.md",
			wantErr:  path.ErrBadPattern,
		},
		{
			name:     "invalid negated glob",
			patterns: []string{"docs/*.md", "!["},
			filePath: "docs/guide.md",
			wantErr:  path.ErrBadPattern,
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			workflow := config.WorkflowPathsRegexConfig{PathsIgnore: tt.patterns}
			ignored, err := workflow.ShouldIgnorePath(tt.filePath)

			if tt.wantErr == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, tt.wantErr)
			}
			assert.Equal(t, tt.wantIgnored, ignored)
		})
	}
}

func TestArianeConfigMerge(t *testing.T) {
	cases := []struct {
		config       *config.ArianeConfig
		otherConfig  *config.ArianeConfig
		mergedConfig *config.ArianeConfig
	}{
		{
			config: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/foo": {Workflows: []string{"foo.yaml"}},
					"/bar": {Workflows: []string{"bar.yaml"}},
				},
			},
			otherConfig: &config.ArianeConfig{},
			mergedConfig: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/foo": {Workflows: []string{"foo.yaml"}},
					"/bar": {Workflows: []string{"bar.yaml"}},
				},
			},
		},
		{
			config: &config.ArianeConfig{},
			otherConfig: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/foo": {Workflows: []string{"foo.yaml"}},
					"/bar": {Workflows: []string{"bar.yaml"}},
				},
			},
			mergedConfig: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/foo": {Workflows: []string{"foo.yaml"}},
					"/bar": {Workflows: []string{"bar.yaml"}},
				},
			},
		},
		{
			config: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/foo": {Workflows: []string{"foo.yaml"}, DependsOn: []string{"/bar"}},
					"/bar": {Workflows: []string{"bar.yaml"}},
				},
			},
			otherConfig: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/foo": {Workflows: []string{}, DependsOn: []string{"/baz"}},
					"/baz": {Workflows: []string{"bar.yaml", "baz.yaml"}},
				},
			},
			mergedConfig: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/foo": {Workflows: []string{"foo.yaml"}, DependsOn: []string{"/baz"}},
					"/bar": {Workflows: []string{"bar.yaml"}},
					"/baz": {Workflows: []string{"bar.yaml", "baz.yaml"}},
				},
			},
		},
		{
			config: &config.ArianeConfig{},
			otherConfig: &config.ArianeConfig{
				AllowedTeams: []string{"team1"},
			},
			mergedConfig: &config.ArianeConfig{
				AllowedTeams: []string{"team1"},
			},
		},
		{
			config: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/foo": {Workflows: []string{"foo.yaml"}},
				},
				Workflows: map[string]config.WorkflowPathsRegexConfig{
					"foo.yaml": {
						PathsIgnoreRegex: "(c|d)/",
					},
				},
				AllowedTeams: []string{
					"team1",
				},
			},
			otherConfig: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/bar": {Workflows: []string{"bar.yaml"}},
				},
				Workflows: map[string]config.WorkflowPathsRegexConfig{
					"bar.yaml": {
						PathsRegex: "(x|y)/",
					},
				},
				AllowedTeams: []string{
					"team2",
				},
			},
			mergedConfig: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/foo": {Workflows: []string{"foo.yaml"}},
					"/bar": {Workflows: []string{"bar.yaml"}},
				},
				Workflows: map[string]config.WorkflowPathsRegexConfig{
					"foo.yaml": {
						PathsIgnoreRegex: "(c|d)/",
					},
					"bar.yaml": {
						PathsRegex: "(x|y)/",
					},
				},
				AllowedTeams: []string{
					"team1",
					"team2",
				},
			},
		},
		{
			config: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/foo": {Workflows: []string{"foo.yaml"}},
				},
				Workflows: map[string]config.WorkflowPathsRegexConfig{
					"foo.yaml": {
						PathsIgnoreRegex: "(c|d)/",
					},
				},
				AllowedTeams: []string{
					"team1",
					"team3",
				},
			},
			otherConfig: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/foo": {Workflows: []string{"enterprise-foo.yaml"}},
					"/bar": {Workflows: []string{"bar.yaml"}},
				},
				Workflows: map[string]config.WorkflowPathsRegexConfig{
					"bar.yaml": {
						PathsRegex: "(x|y)/",
					},
					"foo.yaml": {
						PathsIgnoreRegex: ".*/",
					},
					"enterprise-foo.yaml": {
						PathsRegex: "(y|z)/",
					},
				},
				AllowedTeams: []string{
					"team1",
					"team2",
				},
			},
			mergedConfig: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/bar": {Workflows: []string{"bar.yaml"}},
					"/foo": {Workflows: []string{"foo.yaml", "enterprise-foo.yaml"}},
				},
				Workflows: map[string]config.WorkflowPathsRegexConfig{
					"foo.yaml": {
						PathsIgnoreRegex: ".*/",
					},
					"bar.yaml": {
						PathsRegex: "(x|y)/",
					},
					"enterprise-foo.yaml": {
						PathsRegex: "(y|z)/",
					},
				},
				AllowedTeams: []string{
					"team1",
					"team3",
					"team2",
				},
			},
		},
		{
			config: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/foo": {Workflows: []string{"foo.yaml"}, DependsOn: []string{"/bar"}},
					"/bar": {Workflows: []string{"bar.yaml"}},
				},
			},
			otherConfig: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/baz": {Workflows: []string{"bar.yaml", "baz.yaml"}},
				},
				ReplaceDependsOn: map[string][]string{
					"/bar": []string{"/trolo"},
				},
			},
			mergedConfig: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/foo": {Workflows: []string{"foo.yaml"}, DependsOn: []string{"/trolo"}},
					"/bar": {Workflows: []string{"bar.yaml"}},
					"/baz": {Workflows: []string{"bar.yaml", "baz.yaml"}},
				},
			},
		},
		{
			config: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/foo": {Workflows: []string{"foo.yaml"}, DependsOn: []string{"/bar"}},
					"/bar": {Workflows: []string{"bar.yaml"}},
				},
			},
			otherConfig: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/foo": {Workflows: []string{"enterprise-foo.yaml"}, DependsOn: []string{"/baz"}},
					"/baz": {Workflows: []string{"bar.yaml", "baz.yaml"}},
				},
				ReplaceDependsOn: map[string][]string{
					"/bar": []string{"/trolo"},
				},
			},
			mergedConfig: &config.ArianeConfig{
				Triggers: map[string]config.TriggerConfig{
					"/foo": {Workflows: []string{"foo.yaml", "enterprise-foo.yaml"}, DependsOn: []string{"/baz"}},
					"/bar": {Workflows: []string{"bar.yaml"}},
					"/baz": {Workflows: []string{"bar.yaml", "baz.yaml"}},
				},
			},
		},
	}
	for _, tt := range cases {
		mergedConfig := tt.config.Merge(tt.otherConfig)

		assert.Equal(t, tt.mergedConfig, mergedConfig)
	}
}

func Test_ShouldRunWorkflow(t *testing.T) {
	logger := zerolog.Nop()
	ctx := log.WithLogger(context.Background(), &logger)
	config := &config.ArianeConfig{
		GlobalIgnorePaths: []string{"global-ignore/*", "!global-ignore/keep.go"},
		Triggers: map[string]config.TriggerConfig{
			"/foo":                           {Workflows: []string{"foo.yaml"}},
			"/bar":                           {Workflows: []string{"bar.yaml"}},
			"/enterprise-foo":                {Workflows: []string{"enterprise-foo.yaml"}, DependsOn: []string{"/dependency"}},
			"/dependency":                    {Workflows: []string{"dependency.yaml"}},
			"/no-workflow-config":            {Workflows: []string{"no-workflow-config.yaml"}, DependsOn: []string{"/no-workflow-config-dependency"}},
			"/no-workflow-config-dependency": {Workflows: []string{"no-workflow-config-dependency.yaml"}},
		},
		Workflows: map[string]config.WorkflowPathsRegexConfig{
			"bar.yaml": {
				PathsRegex: "(x|y)/",
			},
			"foo.yaml": {
				PathsIgnoreRegex: "(test|Documentation|myproject)/",
			},
			"enterprise-foo.yaml": {},
			"foobar.yaml": {
				PathsRegex:       "(x|y)/",
				PathsIgnoreRegex: "(test|Documentation|myproject)/",
			},
			"dependency.yaml": {},
			"both-paths-ignore.yaml": {
				PathsRegex:       "(.*)",
				PathsIgnoreRegex: "(test|Documentation|myproject)/",
			},
			"glob-ignore.yaml": {
				PathsIgnore: []string{"docs/*.md", "assets/*.png", "!docs/guide.md", ".github/workflows/glob-ignore.yaml"},
			},
			"invalid-glob-ignore.yaml": {
				PathsIgnore: []string{"["},
			},
			"glob-ignore-with-paths-regex.yaml": {
				PathsRegex:  "src/",
				PathsIgnore: []string{"docs/*.md"},
			},
			"glob-ignore-with-paths-ignore-regex.yaml": {
				PathsIgnoreRegex: "assets/",
				PathsIgnore:      []string{"docs/*.md"},
			},
		},
		AllowedTeams: []string{
			"team1",
			"team2",
		},
	}

	testCases := []struct {
		Workflow       string
		FilenamesJson  []byte
		ExpectedResult bool
		ExpectedReason string
	}{
		// foo.yaml only defines paths-ignore-regex
		{
			Workflow:       "foo.yaml",
			FilenamesJson:  []byte(`[{"filename": ".github/workflows/foo.yaml"}, {"filename": "test/testdata.json"}, {"filename": "nocode/Documentation/operations-guide.rst"}]`),
			ExpectedResult: true,
			ExpectedReason: "changes exist on 3 files, and only one needs to be ignored (test/testdata.json) - not matching all 3 files. WF runs.",
		},
		{
			Workflow:       "foo.yaml",
			FilenamesJson:  []byte(`[{"filename": ".github/workflows/foo.yaml"}, {"filename": ".github/workflows/bar.yaml"}, {"filename": "test/testdata.json"}, {"filename": "Documentation/operations-guide.rst"}]`),
			ExpectedResult: true,
			ExpectedReason: "changes exist on 4 files, including the workflow to trigger - besides other workflows being modified, as well as matching files on paths-ignore-regex",
		},
		{
			Workflow:       "foo.yaml",
			FilenamesJson:  []byte(`[{"filename": ".github/workflows/bar.yaml"}, {"filename": "test/testdata.json"}, {"filename": "Documentation/operations-guide.rst"}]`),
			ExpectedResult: false,
			ExpectedReason: "changes exist on a file that is not matched by paths-ignore-regex, but it is another workflow",
		},
		{
			Workflow:       "foo.yaml",
			FilenamesJson:  []byte(`[{"filename": "test/testdata.json"}, {"filename": "nocode/Documentation/operations-guide.rst"}]`),
			ExpectedResult: true,
			ExpectedReason: "changes exist on a file within the nocode folder (the regexp is actually '^Documentation/')",
		},
		{
			Workflow:       "foo.yaml",
			FilenamesJson:  []byte(`[{"filename": "test/testdata.json"}, {"filename": "Documentation/operations-guide.rst"}]`),
			ExpectedResult: false,
			ExpectedReason: "all changes are matched by paths-ignore-regex",
		},
		{
			Workflow:       "foo.yaml",
			FilenamesJson:  []byte(`[]`),
			ExpectedResult: false,
			ExpectedReason: "No changes committed, hence nothing new to test",
		},
		// bar.yaml only defines paths-regex
		{
			Workflow:       "bar.yaml",
			FilenamesJson:  []byte(`[{"filename": "test/testdata.json"}, {"filename": "x/lib3/handlers/handler.go"}]`),
			ExpectedResult: true,
			ExpectedReason: "changes match a file on paths-regex. Workflow will run.",
		},
		{
			Workflow:       "bar.yaml",
			FilenamesJson:  []byte(`[{"filename": "test/testdata.json"}, {"filename": "Documentation/operations-guide.rst"}]`),
			ExpectedResult: false,
			ExpectedReason: "changes do not match paths-regex, and the workflow to trigger has not been modified. Workflow will not run.",
		},
		{
			Workflow:       "bar.yaml",
			FilenamesJson:  []byte(`[{"filename": "test/testdata.json"}, {"filename": "Documentation/operations-guide.rst"}, {"filename": ".github/workflows/bar.yaml"}]`),
			ExpectedResult: true,
			ExpectedReason: "changes do not match paths-regex, but the workflow to trigger has changed. Workflow will run.",
		},
		// enterprise-foo.yaml does not define paths-regex nor paths-ignore-regex
		{
			Workflow:       "enterprise-foo.yaml",
			FilenamesJson:  []byte(`[{"filename": ".github/workflows/foo.yaml"}, {"filename": ".github/workflows/bar.yaml"}, {"filename": "test/testdata.json"}, {"filename": "nocode/Documentation/operations-guide.rst"}]`),
			ExpectedResult: true,
			ExpectedReason: "changes exist and no paths-regex or paths-ignore-regex are evaluated - no matter 2 out of 4 files are other workflows than the one that will be triggered",
		},
		{
			Workflow:       "enterprise-foo.yaml",
			FilenamesJson:  []byte(`[{"filename": ".github/workflows/foo.yaml"}, {"filename": ".github/workflows/bar.yaml"}]`),
			ExpectedResult: false,
			ExpectedReason: "changes exist and no paths-regex or paths-ignore-regex are evaluated - however, changes on other workflows do not qualify to trigger the actual workflow (enterprise-foo.yaml). WF will not run",
		},
		// foobar.yaml does define both paths-regex and paths-ignore-regex
		{
			Workflow:       "foobar.yaml",
			FilenamesJson:  []byte(`[{"filename": ".github/workflows/foo.yaml"}, {"filename": ".github/workflows/bar.yaml"}, {"filename": "x"}]`),
			ExpectedResult: true,
			ExpectedReason: "changes exist and both paths-regex and paths-ignore-regex are defined - run the workflow because x is matching the paths-regex",
		},
		{
			Workflow:       "foobar.yaml",
			FilenamesJson:  []byte(`[{"filename": "test/test.go"}]`),
			ExpectedResult: false,
			ExpectedReason: "changes exist and both paths-regex and paths-ignore-regex are defined - don't run the workflow because test is explicitly ignored",
		},
		{
			Workflow:       "foobar.yaml",
			FilenamesJson:  []byte(`[{"filename": "Documentation/operations-guide.rst"}]`),
			ExpectedResult: false,
			ExpectedReason: "changes exist and both paths-regex and paths-ignore-regex are defined operations-guide is not matching paths-regex",
		},
		{
			Workflow:       "foobar.yaml",
			FilenamesJson:  []byte(`[]`),
			ExpectedResult: false,
			ExpectedReason: "no changes exist, despite both paths-regex and paths-ignore-regex being defined - the workflow will not run",
		},
		{
			Workflow:       "both-paths-ignore.yaml",
			FilenamesJson:  []byte(`[{"filename": ".github/workflows/foobar.yaml"}]`),
			ExpectedResult: true,
			ExpectedReason: "changes exist and both paths-regex and paths-ignore-regex are defined - run the workflow because foobar workflow got changed",
		},
		{
			Workflow:       "both-paths-ignore.yaml",
			FilenamesJson:  []byte(`[{"filename": "some-file.go"}]`),
			ExpectedResult: true,
			ExpectedReason: "changes exist and both paths-regex and paths-ignore-regex are defined - run the workflow because foobar got changed",
		},
		{
			Workflow:       "both-paths-ignore.yaml",
			FilenamesJson:  []byte(`[{"filename": "test/test.go"}]`),
			ExpectedResult: false,
			ExpectedReason: "changes exist and both paths-regex and paths-ignore-regex are defined - don't run the workflow because only ignored file is changed",
		},
		{
			Workflow:       "glob-ignore.yaml",
			FilenamesJson:  []byte(`[{"filename": "docs/reference.md"}, {"filename": "assets/logo.png"}]`),
			ExpectedResult: false,
			ExpectedReason: "all changed files match paths-ignore globs",
		},
		{
			Workflow:       "glob-ignore.yaml",
			FilenamesJson:  []byte(`[{"filename": "docs/reference.md"}, {"filename": "src/main.go"}]`),
			ExpectedResult: true,
			ExpectedReason: "a changed source file falls outside the ignore globs",
		},
		{
			Workflow:       "glob-ignore.yaml",
			FilenamesJson:  []byte(`[{"filename": "docs/reference.md"}, {"filename": "docs/guide.md"}]`),
			ExpectedResult: true,
			ExpectedReason: "the negated glob restores docs/guide.md and triggers the workflow",
		},
		{
			Workflow:       "glob-ignore.yaml",
			FilenamesJson:  []byte(`[{"filename": ".github/workflows/glob-ignore.yaml"}]`),
			ExpectedResult: false,
			ExpectedReason: "paths-ignore applies to the workflow's own file",
		},
		{
			Workflow:       "enterprise-foo.yaml",
			FilenamesJson:  []byte(`[{"filename": "global-ignore/generated.go"}]`),
			ExpectedResult: false,
			ExpectedReason: "all changed files match global-ignore-paths",
		},
		{
			Workflow:       "enterprise-foo.yaml",
			FilenamesJson:  []byte(`[{"filename": "global-ignore/generated.go"}, {"filename": "src/main.go"}]`),
			ExpectedResult: true,
			ExpectedReason: "a changed file outside global-ignore-paths triggers the workflow",
		},
		{
			Workflow:       "enterprise-foo.yaml",
			FilenamesJson:  []byte(`[{"filename": "global-ignore/generated.go"}, {"filename": "global-ignore/keep.go"}]`),
			ExpectedResult: true,
			ExpectedReason: "a negated global-ignore-paths pattern re-includes the matching file",
		},
		{
			Workflow:       "invalid-glob-ignore.yaml",
			FilenamesJson:  []byte(`[{"filename": "src/main.go"}]`),
			ExpectedResult: false,
			ExpectedReason: "a malformed paths-ignore glob prevents the workflow from running",
		},
		{
			Workflow:       "invalid-glob-ignore.yaml",
			FilenamesJson:  []byte(`[{"filename": ".github/workflows/invalid-glob-ignore.yaml"}]`),
			ExpectedResult: false,
			ExpectedReason: "a malformed paths-ignore glob also prevents a workflow-file change from triggering a run",
		},
		{
			Workflow:       "glob-ignore-with-paths-regex.yaml",
			FilenamesJson:  []byte(`[{"filename": "src/main.go"}]`),
			ExpectedResult: false,
			ExpectedReason: "paths-ignore and paths-regex are mutually exclusive",
		},
		{
			Workflow:       "glob-ignore-with-paths-ignore-regex.yaml",
			FilenamesJson:  []byte(`[{"filename": "src/main.go"}]`),
			ExpectedResult: false,
			ExpectedReason: "paths-ignore and paths-ignore-regex are mutually exclusive",
		},
		{
			Workflow:       "dependency.yaml",
			FilenamesJson:  []byte(`[]`),
			ExpectedResult: false,
			ExpectedReason: "no changes exist",
		},
		{
			Workflow:       "dependency.yaml",
			FilenamesJson:  []byte(`[{"filename": ".github/workflows/foo.yaml"}]`),
			ExpectedResult: false,
			ExpectedReason: "no changes for either dependency or dependant workflow",
		},
		{
			Workflow:       "dependency.yaml",
			FilenamesJson:  []byte(`[{"filename": ".github/workflows/enterprise-foo.yaml"}]`),
			ExpectedResult: true,
			ExpectedReason: "Dependant workflow changed - dependency should be run",
		},
		{
			Workflow:       "no-workflow-config.yaml",
			FilenamesJson:  []byte(`[{"filename": ".github/workflows/foo.yaml"}]`),
			ExpectedResult: false,
			ExpectedReason: "Workflow not changed, not running",
		},
		{
			Workflow:       "no-workflow-config.yaml",
			FilenamesJson:  []byte(`[{"filename": ".github/workflows/no-workflow-config.yaml"}]`),
			ExpectedResult: true,
			ExpectedReason: "Workflow changed, running",
		},
		{
			Workflow:       "no-workflow-config-dependency.yaml",
			FilenamesJson:  []byte(`[{"filename": ".github/workflows/no-workflow-config.yaml"}]`),
			ExpectedResult: true,
			ExpectedReason: "Dependant workflow changed, running",
		},
		{
			Workflow:       "no-workflow-config-dependency.yaml",
			FilenamesJson:  []byte(`[{"filename": ".github/workflows/foo.yaml"}]`),
			ExpectedResult: false,
			ExpectedReason: "Dependant workflow not changed, running",
		},
		{
			Workflow:       "no-workflow-config.yaml",
			FilenamesJson:  []byte(`[{"filename": "main.go"}]`),
			ExpectedResult: true,
			ExpectedReason: "Non-workflow files changed, running",
		},
	}

	for idx, testCase := range testCases {
		files := []*github.CommitFile{}
		if err := json.Unmarshal(testCase.FilenamesJson, &files); err != nil {
			t.Errorf("[TEST%v] ShouldrunWorkflow failed.\nCould not unmarshal the mocked json data.", idx+1)
		}
		result := config.ShouldRunWorkflow(ctx, testCase.Workflow, files)
		if result != testCase.ExpectedResult {
			t.Errorf("[TEST%v] ShouldRunWorkflow failed.\nfiles: %v;\nExpected reason to pass the test: %v", idx+1, files, testCase.ExpectedReason)
		}
	}
}

func TestGetVerbose(t *testing.T) {
	testCases := []struct {
		name           string
		config         *config.ArianeConfig
		expectedResult bool
	}{
		{
			name: "Feedback.Verbose is nil (default zero value)",
			config: &config.ArianeConfig{
				Feedback: config.FeedbackConfig{
					Verbose: nil,
				},
			},
			expectedResult: false,
		},
		{
			name: "Verbose is true",
			config: &config.ArianeConfig{
				Feedback: config.FeedbackConfig{
					Verbose: boolPtr(true),
				},
			},
			expectedResult: true,
		},
		{
			name: "Verbose is false",
			config: &config.ArianeConfig{
				Feedback: config.FeedbackConfig{
					Verbose: boolPtr(false),
				},
			},
			expectedResult: false,
		},
		{
			name:           "Empty config with zero value Feedback",
			config:         &config.ArianeConfig{},
			expectedResult: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := tc.config.GetVerbose()
			assert.Equal(t, tc.expectedResult, result)
		})
	}
}

func TestGetReactions(t *testing.T) {
	testCases := []struct {
		name           string
		yamlConfig     string
		expectedResult bool
	}{
		{
			name:           "Feedback omitted",
			yamlConfig:     "triggers: {}",
			expectedResult: true,
		},
		{
			name: "Reactions disabled",
			yamlConfig: `feedback:
  reactions: false`,
			expectedResult: false,
		},
		{
			name: "Reactions enabled",
			yamlConfig: `feedback:
  reactions: true`,
			expectedResult: true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			var arianeConfig config.ArianeConfig
			err := yaml.Unmarshal([]byte(testCase.yamlConfig), &arianeConfig)
			assert.NoError(t, err)
			assert.Equal(t, testCase.expectedResult, arianeConfig.GetReactions())
		})
	}
}

func TestGetWorkflowsReport(t *testing.T) {
	testCases := []struct {
		name           string
		config         *config.ArianeConfig
		expectedResult bool
	}{
		{
			name: "Feedback.WorkflowsReport is nil (default zero value)",
			config: &config.ArianeConfig{
				Feedback: config.FeedbackConfig{
					WorkflowsReport: nil,
				},
			},
			expectedResult: false,
		},
		{
			name: "WorkflowsReport is true",
			config: &config.ArianeConfig{
				Feedback: config.FeedbackConfig{
					WorkflowsReport: boolPtr(true),
				},
			},
			expectedResult: true,
		},
		{
			name: "WorkflowsReport is false",
			config: &config.ArianeConfig{
				Feedback: config.FeedbackConfig{
					WorkflowsReport: boolPtr(false),
				},
			},
			expectedResult: false,
		},
		{
			name:           "Empty config with zero value Feedback",
			config:         &config.ArianeConfig{},
			expectedResult: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := tc.config.GetWorkflowsReport()
			assert.Equal(t, tc.expectedResult, result)
		})
	}
}

// boolPtr is a helper function to create a pointer to a bool
func boolPtr(b bool) *bool {
	return &b
}

func TestGetVerbose_WithYAMLParsing(t *testing.T) {
	testCases := []struct {
		name           string
		yamlConfig     string
		expectedResult bool
	}{
		{
			name: "Feedback omitted from YAML config",
			yamlConfig: `
triggers:
  /test:
    workflows: ["test.yaml"]
allowed-teams:
  - team1
`,
			expectedResult: false,
		},
		{
			name: "Feedback present but verbose omitted",
			yamlConfig: `
feedback:
  workflows-report: true
triggers:
  /test:
    workflows: ["test.yaml"]
`,
			expectedResult: false,
		},
		{
			name: "Verbose explicitly set to true",
			yamlConfig: `
feedback:
  verbose: true
triggers:
  /test:
    workflows: ["test.yaml"]
`,
			expectedResult: true,
		},
		{
			name: "Verbose explicitly set to false",
			yamlConfig: `
feedback:
  verbose: false
triggers:
  /test:
    workflows: ["test.yaml"]
`,
			expectedResult: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var cfg config.ArianeConfig
			err := yaml.Unmarshal([]byte(tc.yamlConfig), &cfg)
			assert.NoError(t, err)

			result := cfg.GetVerbose()
			assert.Equal(t, tc.expectedResult, result)
		})
	}
}

func TestGetWorkflowsReport_WithYAMLParsing(t *testing.T) {
	testCases := []struct {
		name           string
		yamlConfig     string
		expectedResult bool
	}{
		{
			name: "Feedback omitted from YAML config",
			yamlConfig: `
triggers:
  /test:
    workflows: ["test.yaml"]
allowed-teams:
  - team1
`,
			expectedResult: false,
		},
		{
			name: "Feedback present but workflows-report omitted",
			yamlConfig: `
feedback:
  verbose: true
triggers:
  /test:
    workflows: ["test.yaml"]
`,
			expectedResult: false,
		},
		{
			name: "WorkflowsReport explicitly set to true",
			yamlConfig: `
feedback:
  workflows-report: true
triggers:
  /test:
    workflows: ["test.yaml"]
`,
			expectedResult: true,
		},
		{
			name: "WorkflowsReport explicitly set to false",
			yamlConfig: `
feedback:
  workflows-report: false
triggers:
  /test:
    workflows: ["test.yaml"]
`,
			expectedResult: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var cfg config.ArianeConfig
			err := yaml.Unmarshal([]byte(tc.yamlConfig), &cfg)
			assert.NoError(t, err)

			result := cfg.GetWorkflowsReport()
			assert.Equal(t, tc.expectedResult, result)
		})
	}
}
