// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package config

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/google/go-github/v92/github"
	"gopkg.in/yaml.v3"

	"github.com/cilium/ariane/internal/log"
)

const (
	ArianeConfigPath = ".github/ariane-config.yaml"
)

type ArianeConfig struct {
	Feedback          FeedbackConfig                      `yaml:"feedback,omitempty"`
	Triggers          map[string]TriggerConfig            `yaml:"triggers"`
	Workflows         map[string]WorkflowPathsRegexConfig `yaml:"workflows"`
	AllowedTeams      []string                            `yaml:"allowed-teams,omitempty"`
	RerunConfig       *RerunConfig                        `yaml:"rerun,omitempty"`
	StagesConfig      *StagesConfig                       `yaml:"stages-config,omitempty"`
	ReplaceDependsOn  map[string][]string                 `yaml:"replace-depends-on,omitempty"`
	GlobalIgnorePaths []string                            `yaml:"global-ignore-paths,omitempty"`
}

// FeedbackConfig contains configuration for feedback by ariane bot to the PR in the form of comments
type FeedbackConfig struct {
	// Whether to log verbose feedback
	Verbose *bool `yaml:"verbose,omitempty"`
	// Whether to react to comments and pull request descriptions. The thumbs up marking a
	// command deferred until its dependencies complete is added regardless, as Ariane
	// relies on it to dispatch the command later.
	Reactions *bool `yaml:"reactions,omitempty"`
	// Whether to report on workflows triggered by ariane
	WorkflowsReport *bool `yaml:"workflows-report,omitempty"`
	// Whether to report on all workflows (incl. successful and skipped ones
	ReportAllWorkflows *bool `yaml:"report-all-workflows,omitempty"`
}

type TriggerConfig struct {
	Workflows []string `yaml:"workflows"`
	DependsOn []string `yaml:"depends-on,omitempty"`
}

type WorkflowPathsRegexConfig struct {
	PathsRegex       string   `yaml:"paths-regex"`
	PathsIgnoreRegex string   `yaml:"paths-ignore-regex"`
	PathsIgnore      []string `yaml:"paths-ignore,omitempty"`
}

type Stage struct {
	Workflows []string `yaml:"workflows"`
	Command   string   `yaml:"command"`
}

type StagesConfig struct {
	Label  string  `yaml:"label,omitempty"`
	Stages []Stage `yaml:"stages,omitempty"`
}

type RerunConfig struct {
	Workflows        []string `yaml:"workflows,omitempty"`
	ExcludeWorkflows []string `yaml:"exclude-workflows,omitempty"`
	MaxRetries       int      `yaml:"max-retries,omitempty"`
}

func getArianeConfigFromRepository(client *github.Client, ctx context.Context, owner string, repoName string, configPath string, ref string) (*ArianeConfig, error) {
	fileContent, _, _, err := client.Repositories.GetContents(ctx, owner, repoName, configPath, &github.RepositoryContentGetOptions{Ref: ref})
	if err != nil {
		return nil, fmt.Errorf("failed downloading config file from repository: %w", err)
	}

	configString, err := fileContent.GetContent()
	if err != nil {
		return nil, fmt.Errorf("failed reading config file: %w", err)
	}

	var config ArianeConfig
	if err = yaml.Unmarshal([]byte(configString), &config); err != nil {
		return nil, fmt.Errorf("failed parsing configuration file: %w", err)
	}

	return &config, err
}

// GetArianeConfigFromRepository gets Ariane config from repository at given ref.
func GetArianeConfigFromRepository(client *github.Client, ctx context.Context, owner string, repoName string, ref string) (*ArianeConfig, error) {
	// Get OSS Ariane config first.
	config, err := getArianeConfigFromRepository(client, ctx, owner, repoName, ArianeConfigPath, ref)
	if err != nil {
		return nil, err
	}

	return config, nil
}

// MatchTrigger returns the trigger phrase requested by the given comment, along with the
// regex submatch and the trigger configuration. The trigger regex is anchored, so the
// comment has to be a command on its own rather than merely contain one.
func (config *ArianeConfig) MatchTrigger(ctx context.Context, comment string) (phrase string, submatch []string, trigger TriggerConfig, ok bool) {
	for regex, trigger := range config.Triggers {
		re, err := regexp.Compile(`^` + regex + `$`)
		if err != nil {
			log.FromContext(ctx).Err(err).Msgf("cannot compile regexp %q", regex)
			continue
		}
		if submatch := re.FindStringSubmatch(comment); submatch != nil {
			return regex, submatch, trigger, true
		}
	}
	return "", nil, TriggerConfig{}, false
}

// CheckForTrigger checks if any trigger registered in config matches the given comment.
func (config *ArianeConfig) CheckForTrigger(ctx context.Context, comment string) (submatch []string, workflows []string, dependsOn []string) {
	_, submatch, trigger, ok := config.MatchTrigger(ctx, comment)
	if !ok {
		return nil, nil, nil
	}
	return submatch, trigger.Workflows, trigger.DependsOn
}

func (c *ArianeConfig) GetVerbose() bool {
	if c.Feedback.Verbose == nil {
		return false
	}
	return *c.Feedback.Verbose
}

func (c *ArianeConfig) GetReactions() bool {
	if c.Feedback.Reactions == nil {
		return true
	}
	return *c.Feedback.Reactions
}

func (c *ArianeConfig) GetWorkflowsReport() bool {
	if c.Feedback.WorkflowsReport == nil {
		return false
	}
	return *c.Feedback.WorkflowsReport
}

func (c *ArianeConfig) GetReportAllWorkflows() bool {
	if c.Feedback.ReportAllWorkflows == nil {
		return false
	}
	return *c.Feedback.ReportAllWorkflows
}

// ChangeAffectsWorkflow returns true if file list indicates that `workflow` should be run
func (config *ArianeConfig) ChangeAffectsWorkflow(ctx context.Context, workflow string, files []*github.CommitFile) bool {

	for _, file := range files {
		filename := file.GetFilename()
		if !strings.HasPrefix(filename, ".github/workflows") || filename == `.github/workflows/`+workflow {
			return true
		}
	}
	// If the workflow is a dependency, it should run if any of it's dependant workflows should also run
	return config.IsDependencyOfRunnableWorkflow(ctx, workflow, files)
}

// ShouldRunWorkflow compares given list of files against a workflow's PathsRegex / PathsIgnoreRegex and workflow's filename.
// Return true if any file matches .github/workflows/{workflow} OR .if any file matches PathsRegex
// OR if any file does NOT match PathsIgnoreRegex AND does NOT have .github/workflow prefix
// Return false otherwise.
func (config *ArianeConfig) ShouldRunWorkflow(ctx context.Context, workflow string, files []*github.CommitFile) bool {
	// No new commits, skip re-running workflows
	if len(files) == 0 {
		return false
	}

	workflowConfig, exists := config.Workflows[workflow]
	// No workflow definition for the triggered workflow by a command
	// 	- /command is expected to trigger one or more workflows
	//	- these workflows are expected to be defined under the "workflows:" section
	if !exists {
		return config.ChangeAffectsWorkflow(ctx, workflow, files)
	}

	// If the workflow is a dependency, it should run if any of it's dependant workflows should also run
	if config.IsDependencyOfRunnableWorkflow(ctx, workflow, files) {
		return true
	}

	var re, reIgnore *regexp.Regexp
	var err error

	if workflowConfig.PathsRegex != "" {
		if len(workflowConfig.PathsIgnore) > 0 {
			log.FromContext(ctx).Error().Msg("paths-ignore cannot be used with paths-regex")
			return false
		}
		if re, err = regexp.Compile(`^` + workflowConfig.PathsRegex); err != nil {
			log.FromContext(ctx).Err(err).Msgf("cannot compile regexp %q", workflowConfig.PathsRegex)
			return false
		}
	}
	if workflowConfig.PathsIgnoreRegex != "" {
		if len(workflowConfig.PathsIgnore) > 0 {
			log.FromContext(ctx).Error().Msg("paths-ignore cannot be used with paths-regex")
			return false
		}
		if reIgnore, err = regexp.Compile(`^` + workflowConfig.PathsIgnoreRegex); err != nil {
			log.FromContext(ctx).Err(err).Msgf("cannot compile regexp %q", workflowConfig.PathsIgnoreRegex)
			return false
		}
	}

	numberIgnoredFiles := 0
	for _, file := range files {
		filename := file.GetFilename()
		// Run the workflow if:
		//	Any file under .github/workflows has changed (including the WF itself)
		// 	PathsRegex has a match
		// Note: .github/workflows contains env-vars, dependent workflows (e.g. workflow_call),
		// and other files which may be relevant to the current workflow
		// (common ones [env-vars] + specific of the workflow [dependent WF])
		// if strings.HasPrefix(filename, ".github/workflows") || re.MatchString(filename) {
		// 	return true
		// }

		ignoredGlobally, err := config.ShouldIgnorePath(filename)
		if err != nil {
			log.FromContext(ctx).Err(err).Msgf("cannot match file %q against global-ignore-paths list, path is malformed", filename)
			return false
		}
		if ignoredGlobally {
			numberIgnoredFiles += 1
			continue
		}

		// Alternatively, only run the workflow if:
		//	The workflow file has been updated
		//	PathsRegex has a match
		if filename == `.github/workflows/`+workflow || (re != nil && re.MatchString(filename)) {
			// Flag any finding within PathsIgnoreRegex or paths-ignore list
			ignoredPath, err := workflowConfig.ShouldIgnorePath(filename)
			if err != nil {
				log.FromContext(ctx).Err(err).Msgf("cannot match file %q against paths-ignore list, path is malformed", filename)
				return false
			}

			if (reIgnore != nil && reIgnore.MatchString(filename)) || ignoredPath {
				numberIgnoredFiles += 1
			} else {
				return true
			}
			continue
		} else if strings.HasPrefix(filename, ".github/workflows") {
			// A change on a different workflow (e.g. bar.yaml) does not qualify to re-run
			// the one we are validating (e.g. foo.yaml)
			numberIgnoredFiles += 1
			continue
		}

		ignoredPath, err := workflowConfig.ShouldIgnorePath(filename)
		if err != nil {
			log.FromContext(ctx).Err(err).Msgf("cannot match file %q against paths-ignore list, path is malformed", filename)
			return false
		}
		// Flag any finding within PathsIgnoreRegex or paths-ignore list
		if (reIgnore != nil && reIgnore.MatchString(filename)) || ignoredPath {
			numberIgnoredFiles += 1
		}
	}

	// the workflow (e.g. foo.yaml) does not change
	// PathsRegex exists (no match, or we would have returned immediately),
	// PathIgnoreRegex does not exist
	// PathIgnore is not set
	// expectation: the workflow (e.g. foo.yaml) should not run
	if re != nil && reIgnore == nil && len(workflowConfig.PathsIgnore) == 0 {
		return false
	}

	// At this point, we know there are files committed. If all the files match
	// PathsIgnoreRegex (numberIgnoredFiles == len(files)) or other workflows than,
	// the one we are evaluating, then do not run the WF
	// Otherwise, do run it
	return numberIgnoredFiles < len(files)
}

// Merge merges the ariane configuration given in other into the one given in config. A trigger or
// workflow specified in other will take precedence over the one in config.
func (config *ArianeConfig) Merge(other *ArianeConfig) *ArianeConfig {
	if config.Triggers == nil && len(other.Triggers) > 0 {
		config.Triggers = make(map[string]TriggerConfig)
	}

	// replace-depends-on is a special case where we want to replace the dependencies of a trigger with an explicit
	// declaration of new dependencies (useful if we don't want to reconfigure the trigger in the second file,
	// but we want to alter dependencies)
	for k, v := range config.Triggers {
		var newDependsOnList []string
		for _, dep := range v.DependsOn {
			if newDependsOn, ok := other.ReplaceDependsOn[dep]; ok {
				newDependsOnList = append(newDependsOnList, newDependsOn...)
			} else {
				newDependsOnList = append(newDependsOnList, dep)
			}
		}
		if len(newDependsOnList) > 0 {
			v.DependsOn = newDependsOnList
			config.Triggers[k] = v
		}
	}

	// merge triggers (except the depends-on values for triggers that exist in both config files)
	for k, v := range other.Triggers {
		// Append enterprise-only workflows to existing OSS ones instead of replacing them.
		if trigger, ok := config.Triggers[k]; ok {
			trigger.Workflows = append(trigger.Workflows, v.Workflows...)
			// overwrite dependencies in case we override workflows in a trigger
			trigger.DependsOn = v.DependsOn
			config.Triggers[k] = trigger
		} else {
			config.Triggers[k] = v
		}
	}

	if config.Workflows == nil && len(other.Workflows) > 0 {
		config.Workflows = make(map[string]WorkflowPathsRegexConfig)
	}
	for k, v := range other.Workflows {
		config.Workflows[k] = v
	}

	if len(config.AllowedTeams) == 0 {
		config.AllowedTeams = other.AllowedTeams
	} else {
		slices.Sort(config.AllowedTeams)
		for _, team := range other.AllowedTeams {
			if !slices.Contains(config.AllowedTeams, team) {
				config.AllowedTeams = append(config.AllowedTeams, team)
			}
		}
	}

	// Merge feedback configuration
	if other.Feedback.Verbose != nil {
		config.Feedback.Verbose = other.Feedback.Verbose
	}
	if other.Feedback.Reactions != nil {
		config.Feedback.Reactions = other.Feedback.Reactions
	}
	if other.Feedback.WorkflowsReport != nil {
		config.Feedback.WorkflowsReport = other.Feedback.WorkflowsReport
	}
	if other.Feedback.ReportAllWorkflows != nil {
		config.Feedback.ReportAllWorkflows = other.Feedback.ReportAllWorkflows
	}

	if other.StagesConfig != nil {
		config.StagesConfig = other.StagesConfig
	}

	if len(other.GlobalIgnorePaths) > 0 {
		config.GlobalIgnorePaths = other.GlobalIgnorePaths
	}

	return config
}

func (config *ArianeConfig) IsDependencyOfRunnableWorkflow(ctx context.Context, workflow string, files []*github.CommitFile) bool {

	var triggersContainingWorkflow []string
	for triggerName, trigger := range config.Triggers {
		for _, w := range trigger.Workflows {
			if w == workflow {
				triggersContainingWorkflow = append(triggersContainingWorkflow, triggerName)
			}
		}
	}

	if len(triggersContainingWorkflow) == 0 {
		return false //workflow is not in any trigger
	}

	for _, trigger := range config.Triggers {
		for _, dependency := range trigger.DependsOn {
			for _, triggerWithOGWorkflow := range triggersContainingWorkflow {
				if dependency == triggerWithOGWorkflow {
					// original workflow is a dependency of this trigger, check if any workflow from this trigger should run
					for _, dependentWorkflow := range trigger.Workflows {
						if config.ShouldRunWorkflow(ctx, dependentWorkflow, files) {
							return true
						}
					}
				}
			}
		}
	}

	return false
}

func (w WorkflowPathsRegexConfig) ShouldIgnorePath(filePath string) (ignored bool, err error) {
	return shouldIgnorePath(filePath, w.PathsIgnore)
}

func (c *ArianeConfig) ShouldIgnorePath(filePath string) (ignored bool, err error) {
	return shouldIgnorePath(filePath, c.GlobalIgnorePaths)
}

func shouldIgnorePath(filePath string, ignorePaths []string) (ignored bool, err error) {
	for _, ignore := range ignorePaths {
		if strings.HasPrefix(ignore, "!") {
			// If the ignore pattern starts with "!", it means we want to un-ignore this path if it matches.
			if ignored {
				i, err := doublestar.PathMatch(ignore[1:], filePath)
				ignored = !i
				if err != nil {
					return false, err
				}
			}
		} else {
			// we ignore the path if it was already ignored or if it matches the current ignore pattern
			i, err := doublestar.PathMatch(ignore, filePath)
			ignored = ignored || i
			if err != nil {
				return false, err
			}
		}
	}
	return ignored, nil
}
