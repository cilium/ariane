// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/cilium/ariane/internal/config"
	"github.com/google/go-github/v92/github"
	"github.com/rs/zerolog"
	"github.com/shurcooL/githubv4"
	"gopkg.in/yaml.v3"
)

type WorkflowProcessor struct {
	client       *github.Client
	clientv4     *githubv4.Client
	arianeConfig *config.ArianeConfig
	owner        string
	repo         string
	logger       zerolog.Logger
	runDelay     time.Duration
	appBotLogin  string
}

func (w *WorkflowProcessor) processWorkflow(
	ctx context.Context,
	workflow string,
	files []*github.CommitFile,
	workflowDispatchEvent github.CreateWorkflowDispatchEventRequest,
	sha string,
) *workflowStatus {
	// Check if a matching workflow run should prevent dispatching another run.
	if w.shouldSkipWorkflow(ctx, workflow, sha) {
		if w.arianeConfig.GetReportAllWorkflows() {
			return &workflowStatus{name: workflow, status: workflowStatusAlreadyCompleted}
		}
		return nil
	}

	// Check if workflow should run based on file changes
	if w.shouldRunWorkflow(ctx, workflow, files) {
		if err := w.triggerWorkflow(ctx, workflow, workflowDispatchEvent); err != nil {
			w.logger.Error().Err(err).Msgf("Failed to trigger workflow %s", workflow)
			return &workflowStatus{name: workflow, status: workflowStatusFailed}
		}
		if w.arianeConfig.GetReportAllWorkflows() {
			return &workflowStatus{name: workflow, status: workflowStatusTriggered}
		}
		return nil
	}

	// Workflow should be skipped
	if err := w.markWorkflowAsSkipped(ctx, workflow, sha, workflowDispatchEvent.Ref); err != nil {
		w.logger.Error().Err(err).Msgf("Failed to mark workflow %s as skipped", workflow)
		return &workflowStatus{name: workflow, status: workflowStatusFailedToMarkSkipped}
	}
	if w.arianeConfig.GetReportAllWorkflows() {
		return &workflowStatus{name: workflow, status: workflowStatusSkipped}
	}
	return nil
}

func (w *WorkflowProcessor) shouldSkipWorkflow(ctx context.Context, workflow, SHA string) bool {
	runListOpts := &github.ListWorkflowRunsOptions{HeadSHA: SHA, ListOptions: github.ListOptions{PerPage: 1}}
	runs, _, err := w.client.Actions.ListWorkflowRunsByFileName(ctx, w.owner, w.repo, workflow, runListOpts)
	if err != nil {
		w.logger.Err(err).Msgf("Failed to retrieve list of workflow %s runs for sha=%s", workflow, SHA)
		return false
	}

	// Skip active, successful, or skipped runs; retry failed jobs in place.
	if runs != nil && len(runs.WorkflowRuns) > 0 {
		lastRun := runs.WorkflowRuns[0]
		status := lastRun.GetStatus()
		w.logger.Debug().Msgf("shouldSkipWorkflow? %s/%s:%s, workflow: %s, status: %s, conclusion: %s", w.owner, w.repo, SHA, workflow, status, lastRun.GetConclusion())
		switch status {
		case "in_progress", "pending", "queued", "requested", "waiting":
			w.logger.Debug().Msgf("Skipping, workflow %s already has a run with status %s", workflow, status)
			return true
		case "completed":
			switch conc := lastRun.GetConclusion(); conc {
			case "success", "skipped":
				w.logger.Debug().Msgf("Skipping, workflow %s run successfully with the conclusion %s, and there are no changes since the last run", workflow, conc)
				return true
			case "failure":
				var wg sync.WaitGroup
				w.rerunFailedJobs(ctx, workflow, lastRun.GetID(), &wg)
				return true
			}
		}
	} else {
		w.logger.Debug().Msgf("cannot skip workflow %s on %s/%s:%s. 'runs' value is nil? %v. Otherwise, no checks run for this workflow", workflow, w.owner, w.repo, SHA, runs == nil)
	}
	// Other statuses and conclusions will not be skipped
	return false
}

func (w *WorkflowProcessor) shouldRunWorkflow(ctx context.Context, workflow string, files []*github.CommitFile) bool {
	return w.arianeConfig.ShouldRunWorkflow(ctx, workflow, files)
}

func (w *WorkflowProcessor) triggerWorkflow(ctx context.Context, workflow string, event github.CreateWorkflowDispatchEventRequest) error {
	if _, _, err := w.client.Actions.CreateWorkflowDispatchEventByFileName(ctx, w.owner, w.repo, workflow, event); err != nil {
		w.logger.Error().Err(err).Msg("Failed to create workflow dispatch event")
		return err
	}
	return nil
}

func (w *WorkflowProcessor) rerunFailedJobs(ctx context.Context, workflow string, runID int64, wg *sync.WaitGroup) {
	jobListOpts := &github.ListWorkflowJobsOptions{ListOptions: github.ListOptions{PerPage: 100}}
	wg.Add(1)
	go func() {
		defer wg.Done()

		ctx = context.WithoutCancel(ctx)

		var jobID int64
		for {
			jobs, response, err := w.client.Actions.ListWorkflowJobs(ctx, w.owner, w.repo, runID, jobListOpts)
			if err != nil {
				w.logger.Err(err).Msgf("Failed to list workflow %s jobs run_id %d", workflow, runID)
				return
			}

			for _, job := range jobs.Jobs {
				if job.GetName() == "Commit Status Start" {
					jobID = job.GetID()
				}
			}
			if response == nil || response.NextPage == 0 {
				break
			}
			jobListOpts.Page = response.NextPage
		}
		if jobID != 0 {
			w.logger.Debug().Msgf("re-running commit-status-start job %d", jobID)
			if _, err := w.client.Actions.RerunJobByID(ctx, w.owner, w.repo, jobID); err != nil {
				w.logger.Error().Err(err).Msgf("Failed to re-run commit-status-start job_id %d", jobID)
				return
			}
			time.Sleep(w.runDelay)
		}

		w.logger.Debug().Msgf("re-running failed workflow %s run_id %d", workflow, runID)
		if _, err := w.client.Actions.RerunFailedJobsByID(ctx, w.owner, w.repo, runID); err != nil {
			w.logger.Error().Err(err).Msgf("Failed to re-run workflow %s job_id %d", workflow, runID)
		}
	}()
}

// markWorkflowAsSkipped creates a skipped check run on SHA. The check is named
// after the workflow at ref, the ref the workflow is dispatched on, so that it
// matches the name a real run would report.
func (w *WorkflowProcessor) markWorkflowAsSkipped(ctx context.Context, workflow, SHA, ref string) error {
	name, err := w.getWorkflowName(ctx, workflow, ref)
	if err != nil {
		w.logger.Error().Err(err).Msg("Failed to retrieve workflow name")
		return err
	}

	checkRunOptions := github.CreateCheckRunOptions{
		Name:       name,
		HeadSHA:    SHA,
		Status:     new("completed"),
		Conclusion: new("skipped"),
	}
	if _, _, err := w.client.Checks.CreateCheckRun(ctx, w.owner, w.repo, checkRunOptions); err != nil {
		w.logger.Error().Err(err).Msg("Failed to set check run")
		return err
	}
	return nil
}

// Creates a reference for a workflow, in order to run it via workflow_dispatch
func (w *WorkflowProcessor) createWorkflowDispatchEvent(prNumber int, contextRef, headSHA, baseSHA string, submatch []string) github.CreateWorkflowDispatchEventRequest {
	workflowDispatchEvent := github.CreateWorkflowDispatchEventRequest{
		Ref: contextRef,
		// These are parameters (inputs) on workflow_dispatch
		Inputs: map[string]interface{}{
			"PR-number":   strconv.Itoa(prNumber),
			"context-ref": contextRef,
			"SHA":         headSHA,
			"base-SHA":    baseSHA,
		},
	}

	if len(submatch) > 1 {
		extraArgs, err := json.Marshal(submatch[1])
		if err == nil {
			workflowDispatchEvent.Inputs["extra-args"] = string(extraArgs)
		}
	}
	return workflowDispatchEvent
}

// getPRFiles returns the list of files updated as part of a PR
func (w *WorkflowProcessor) getPRFiles(ctx context.Context, prNumber int) ([]*github.CommitFile, error) {
	var files []*github.CommitFile
	opt := &github.ListOptions{PerPage: 100}
	for {
		newFiles, response, err := w.client.PullRequests.ListFiles(ctx, w.owner, w.repo, prNumber, opt)
		if err != nil {
			w.logger.Error().Err(err).Msgf("Failed to retrieve list of files from PR")
			return nil, err
		}
		files = append(files, newFiles...)
		if response.NextPage == 0 {
			break
		}
		opt.Page = response.NextPage
	}
	return files, nil
}

type TriggerSkippedDependencyInProgressError string

func (e TriggerSkippedDependencyInProgressError) Error() string {
	return string(e)
}

func (w *WorkflowProcessor) processWorkflowsForTrigger(ctx context.Context, submatch []string, prNumber int, contextRef, headSHA, baseSHA string, workflowsToTrigger, dependsOn []string, commenter *GithubCommenter) error {
	w.logger.Debug().Msgf("Found trigger phrase: %q", submatch)

	// Check if this trigger has dependencies
	if len(dependsOn) > 0 {
		w.logger.Debug().Msgf("Trigger depends on: %q", dependsOn)
		for _, dep := range dependsOn {
			canProceed, inProgress, err := w.checkTriggerDependency(ctx, dep, headSHA, contextRef)
			if err != nil {
				return fmt.Errorf("failed to check trigger dependency %q: %v", dep, err)
			}
			if !canProceed {
				var comment string
				if inProgress {
					comment = fmt.Sprintf("Skipping trigger: dependency %q is still in progress. Trigger will be retriggered after dependency completes.", dep)
					w.logger.Info().Msg(comment)
					err := TriggerSkippedDependencyInProgressError(comment)
					return err
				} else {
					comment = fmt.Sprintf("Skipping trigger: dependency %q has not completed successfully", dep)
					w.logger.Info().Msg(comment)
				}

				return errors.New(comment)
			}
			w.logger.Debug().Msgf("Dependency %q check passed", dep)
		}
	}

	workflowDispatchEvent := w.createWorkflowDispatchEvent(prNumber, contextRef, headSHA, baseSHA, submatch)

	files, err := w.getPRFiles(ctx, prNumber)
	if err != nil {
		comment := fmt.Sprintf("Failed to retrieve pull request files: %v", err)
		if w.arianeConfig.GetVerbose() {
			_ = commenter.commentOnPullRequest(ctx, prNumber, comment)
		}
		return err
	}

	var workflowStatuses []workflowStatus

	for _, workflow := range workflowsToTrigger {
		status := w.processWorkflow(ctx, workflow, files, workflowDispatchEvent, headSHA)
		if status != nil {
			workflowStatuses = append(workflowStatuses, *status)
		}
	}

	// Build summary comment with workflow status table
	if w.arianeConfig.GetVerbose() && w.arianeConfig.GetWorkflowsReport() && len(workflowStatuses) > 0 {
		comment := buildWorkflowStatusTable(workflowStatuses)
		_ = commenter.commentOnPullRequest(ctx, prNumber, comment)
	}
	return nil
}

// checkTriggerDependency checks if all workflows from the dependency trigger have completed successfully or been skipped
func (w *WorkflowProcessor) checkTriggerDependency(ctx context.Context, dependsOnTrigger, sha, ref string) (canRun bool, inProgress bool, err error) {
	// Get the trigger configuration for the dependency
	dependencyTrigger, exists := w.arianeConfig.Triggers[dependsOnTrigger]
	if !exists {
		return false, false, fmt.Errorf("dependency trigger %q not found in configuration", dependsOnTrigger)
	}

	// Check all workflows from the dependency trigger
	for _, workflow := range dependencyTrigger.Workflows {
		// Get workflow runs for this SHA
		runListOpts := &github.ListWorkflowRunsOptions{
			HeadSHA:     sha,
			ListOptions: github.ListOptions{PerPage: 10},
		}
		runs, _, err := w.client.Actions.ListWorkflowRunsByFileName(ctx, w.owner, w.repo, workflow, runListOpts)
		if err != nil {
			return false, false, fmt.Errorf("failed to list workflow runs for %s: %w", workflow, err)
		}

		var status string
		var conclusion string
		if runs.GetTotalCount() == 0 {
			// No runs found for this workflow - dependency not satisfied
			w.logger.Debug().Msgf("No runs found for dependency workflow %s", workflow)

			check, err := w.getWorkflowCheck(ctx, workflow, sha, ref)
			if err != nil {
				return false, false, err
			}

			status = check.GetStatus()
			conclusion = check.GetConclusion()
		} else {
			// Check if the latest run has completed successfully or been skipped
			latestRun := runs.WorkflowRuns[0]
			status = latestRun.GetStatus()
			conclusion = latestRun.GetConclusion()
		}

		w.logger.Debug().Msgf("Dependency workflow %s: status=%s, conclusion=%s", workflow, status, conclusion)

		// Conclusion must be success or skipped
		if conclusion != "success" && conclusion != "skipped" {
			inProgress = status == "in_progress" || status == "queued"
			if inProgress {
				w.logger.Debug().Msgf("Dependency workflow %s is still in progress (conclusion: %s)", workflow, conclusion)
			} else {
				w.logger.Debug().Msgf("Dependency workflow %s did not succeed (conclusion: %s)", workflow, conclusion)
			}
			return false, inProgress, nil
		}
	}

	// All dependency workflows have completed successfully or been skipped
	return true, false, nil
}

type namedWorkflow struct {
	Name string `yaml:"name"`
}

// getWorkflowName returns the workflow's name as defined at ref, which can
// differ from the default branch name returned by the workflows API.
func (w *WorkflowProcessor) getWorkflowName(ctx context.Context, workflow, ref string) (string, error) {
	content, _, _, err := w.client.Repositories.GetContents(ctx, w.owner, w.repo, ".github/workflows/"+workflow, &github.RepositoryContentGetOptions{Ref: ref})
	if err != nil {
		return "", err
	}

	fileContent, err := content.GetContent()
	if err != nil {
		return "", err
	}

	nameSource := namedWorkflow{}
	err = yaml.Unmarshal([]byte(fileContent), &nameSource)
	if err != nil {
		return "", err
	}

	if nameSource.Name == "" {
		return "", fmt.Errorf("workflow %s doesn't have a name", workflow)
	}
	return nameSource.Name, nil
}

// getWorkflowCheck returns the check run on sha for the workflow, looked up by
// its name at ref like markWorkflowAsSkipped names it.
func (w *WorkflowProcessor) getWorkflowCheck(ctx context.Context, workflow, sha, ref string) (*github.CheckRun, error) {
	name, err := w.getWorkflowName(ctx, workflow, ref)
	if err != nil {
		return nil, err
	}

	checks, _, err := w.client.Checks.ListCheckRunsForRef(ctx, w.owner, w.repo, sha, &github.ListCheckRunsOptions{CheckName: &name})
	if err != nil {
		return nil, err
	}

	if len(checks.CheckRuns) > 0 {
		return checks.CheckRuns[0], nil
	}
	return nil, fmt.Errorf("no %s checks found for workflow %s", name, workflow)
}

// runIsTriggerDependency reports whether the completed workflow run is one of the
// workflows of the given trigger dependencies.
func (w *WorkflowProcessor) runIsTriggerDependency(workflowRun *github.WorkflowRun, dependsOn []string) (bool, error) {
	runWorkflow := filepath.Base(workflowRun.GetPath())
	for _, dependencyTriggerPhrase := range dependsOn {
		dependencyTrigger, ok := w.arianeConfig.Triggers[dependencyTriggerPhrase]
		if !ok {
			return false, errors.New("dependency trigger " + dependencyTriggerPhrase + " not found in Ariane trigger config")
		}

		if slices.Contains(dependencyTrigger.Workflows, runWorkflow) {
			return true, nil
		}
	}
	return false, nil
}

const commentSince = -3 * time.Hour
const commentLookbackLimit = 100

// requestedCommand is a pull request comment that is a command on its own and that Ariane
// deferred, together with the submatch of the trigger regex it matched and the ID of the
// pending marker it carries.
type requestedCommand struct {
	comment    *github.IssueComment
	submatch   []string
	reactionID int64
}

// findPendingCommands resolves the pull request's comments from the last commentSince to
// the deferred command each of the given triggers is awaiting, keyed by trigger phrase.
// Resolution goes through MatchTrigger, the same anchored match the issue_comment handler
// applies, so a command is only ever acted on as the trigger it would have been dispatched
// as when it was posted.
func (w *WorkflowProcessor) findPendingCommands(ctx context.Context, prNumber int, triggers map[string]config.TriggerConfig, commenter *GithubCommenter) (map[string]requestedCommand, error) {
	comments, err := getComments(ctx, w.client, w.owner, w.repo, prNumber, w.logger, time.Now().Add(commentSince), commentLookbackLimit)
	if err != nil {
		return nil, err
	}

	commands := make(map[string]requestedCommand)
	// A trigger is settled once its most recent pending command is found, or once a
	// marker lookup for it failed: an older command could then be picked over a more
	// recent one that is pending as well.
	settled := make(map[string]bool)
	// Comments are listed oldest first, so walk them from the most recent one.
	for i := len(comments) - 1; i >= 0 && len(settled) < len(triggers); i-- {
		comment := comments[i]
		triggerPhrase, submatch, _, ok := w.arianeConfig.MatchTrigger(ctx, comment.GetBody())
		if !ok || settled[triggerPhrase] {
			continue
		}
		if _, wanted := triggers[triggerPhrase]; !wanted {
			continue
		}

		reactionID, err := w.pendingTriggerMarker(ctx, commenter, comment)
		if err != nil {
			w.logger.Error().Err(err).Msgf("Failed to look up the pending marker on comment %d", comment.GetID())
			settled[triggerPhrase] = true
			continue
		}
		if reactionID == 0 {
			w.logger.Debug().Msgf("Comment %d carries no pending marker, not dispatching trigger '%s' for it", comment.GetID(), triggerPhrase)
			continue
		}

		settled[triggerPhrase] = true
		commands[triggerPhrase] = requestedCommand{comment: comment, submatch: submatch, reactionID: reactionID}
	}
	return commands, nil
}

// pendingTriggerMarker returns the ID of the pending marker Ariane left on the comment,
// or 0 if the command is not awaiting its dependencies.
func (w *WorkflowProcessor) pendingTriggerMarker(ctx context.Context, commenter *GithubCommenter, comment *github.IssueComment) (int64, error) {
	// The comment listing carries a summary of the reactions on each comment. When it
	// says there is no thumbs up at all, no marker can be there and the lookup that
	// would say so is not worth a request. An absent summary proves nothing, so the
	// lookup still decides.
	if reactions := comment.GetReactions(); reactions != nil && reactions.GetPlusOne() == 0 {
		return 0, nil
	}

	return commenter.findReaction(ctx, comment.GetID(), pendingTriggerReaction, w.appBotLogin)
}

// processDependantWorkflows dispatches the commands requested on the pull request within
// the last commentSince whose trigger depends on the completed workflow run, once every
// one of that trigger's dependencies is satisfied.
func (w *WorkflowProcessor) processDependantWorkflows(ctx context.Context, pullRequest *github.PullRequest, prNumber int, workflowRun *github.WorkflowRun) error {
	// Only a trigger that depends on the completed workflow run can have a command
	// waiting on it, and listing the pull request's comments is only worth it if there
	// is at least one such trigger.
	dependentTriggers := make(map[string]config.TriggerConfig)
	for triggerPhrase, trigger := range w.arianeConfig.Triggers {
		isDependency, err := w.runIsTriggerDependency(workflowRun, trigger.DependsOn)
		if err != nil {
			return err
		}
		if isDependency {
			dependentTriggers[triggerPhrase] = trigger
		}
	}
	if len(dependentTriggers) == 0 {
		return nil
	}

	// Looking up the pending markers is cheaper than checking the dependencies, so only
	// the triggers with a pending command have their dependencies checked.
	commenter := NewGithubCommenter(w.client, w.owner, w.repo, w.logger)
	commenter.setReactionsEnabled(w.arianeConfig.GetReactions())
	commands, err := w.findPendingCommands(ctx, prNumber, dependentTriggers, commenter)
	if err != nil {
		w.logger.Error().Err(err).Msgf("Failed to retrieve comments for PR #%d", prNumber)
		return err
	}

nextTrigger:
	for triggerPhrase, trigger := range dependentTriggers {
		command, pending := commands[triggerPhrase]
		if !pending {
			continue
		}

		contextRef, headSHA, baseSHA := determineContextRef(pullRequest, w.owner, w.repo, w.logger)

		// Every one of the trigger's dependencies must be satisfied before the workflows
		// are dispatched, not just the one the completed run belongs to.
		for _, dependencyTriggerPhrase := range trigger.DependsOn {
			dependencySatisfied, _, err := w.checkTriggerDependency(ctx, dependencyTriggerPhrase, headSHA, contextRef)
			if err != nil {
				w.logger.Error().Err(err).Msgf("Failed to check dependency '%s' for trigger '%s'", dependencyTriggerPhrase, triggerPhrase)
				continue nextTrigger
			}
			if !dependencySatisfied {
				w.logger.Debug().Msgf("Dependency '%s' for trigger '%s' is not satisfied yet", dependencyTriggerPhrase, triggerPhrase)
				continue nextTrigger
			}
		}

		w.logger.Info().Msgf("All dependencies for trigger '%s' are satisfied, dispatching the workflows requested in comment %d on PR #%d", triggerPhrase, command.comment.GetID(), prNumber)

		if err := w.processWorkflowsForTrigger(ctx, command.submatch, prNumber, contextRef, headSHA, baseSHA, trigger.Workflows, trigger.DependsOn, commenter); err != nil {
			// Leave the marker in place so that the command is retried when the next
			// dependency run completes, rather than being silently dropped.
			w.logger.Error().Err(err).Msgf("Failed to dispatch workflows for trigger '%s' on PR #%d", triggerPhrase, prNumber)
			continue
		}

		// The command has been acted on: consume the marker so it is not dispatched twice,
		// and record on the comment that it went through.
		if err := commenter.removeReaction(ctx, command.comment.GetID(), command.reactionID); err != nil {
			w.logger.Error().Err(err).Msgf("Failed to remove the pending marker from comment %d", command.comment.GetID())
		}
		if err := commenter.reactToComment(ctx, command.comment.GetID(), "rocket"); err != nil {
			w.logger.Error().Err(err).Msgf("Failed to react to comment %d", command.comment.GetID())
		}
		if err := minimizeComment(ctx, w.clientv4, command.comment); err != nil {
			w.logger.Error().Err(err).Msgf("Failed minimize comment %d", command.comment.GetID())
		}
	}

	return nil
}

func (w *WorkflowProcessor) processStages(ctx context.Context, pullRequest *github.PullRequest, prNumber int, event *github.WorkflowRunEvent, workflowRun *github.WorkflowRun) error {
	// Check if stages are configured
	if w.arianeConfig.StagesConfig == nil {
		w.logger.Debug().Msg("No stages configured")
		return nil
	}

	requiredLabel := w.arianeConfig.StagesConfig.Label
	if requiredLabel == "" {
		w.logger.Debug().Msg("No label for stages configured")
		return nil
	}

	// Check if the PR has the required label
	hasLabel, err := prHasLabel(ctx, w.client, pullRequest, requiredLabel, w.logger)
	if err != nil {
		w.logger.Error().Err(err).Msgf("Failed to check labels for PR #%d", prNumber)
		return err
	}

	if !hasLabel {
		w.logger.Debug().Msgf("PR #%d does not have %s label, skipping", prNumber, requiredLabel)
		return nil
	}

	w.logger.Info().Msgf("PR #%d has %s label, processing workflow run", prNumber, requiredLabel)

	// Get the workflow filename
	workflowPath := event.GetWorkflow().GetPath()
	workflowFileName := filepath.Base(workflowPath)

	// Find matching stage configuration
	matchedStages := make([]config.Stage, 0)
	for _, stage := range w.arianeConfig.StagesConfig.Stages {
		for _, workflow := range stage.Workflows {
			if workflow == workflowFileName {
				matchedStages = append(matchedStages, stage)
				w.logger.Info().Msgf("Workflow %s completed, matched stage with command: %s", workflowFileName, stage.Command)
			}
		}
	}

	if len(matchedStages) == 0 {
		w.logger.Debug().Msgf("Workflow %s has no configured handler", workflowFileName)
		return nil
	}

	// Check that all workflows in the stage have completed successfully
	for _, stage := range matchedStages {
		for _, workflow := range stage.Workflows {
			workflowRuns, err := getWorkflowRuns(ctx, w.client, w.owner, w.repo, workflow, workflowRun.GetHeadSHA(), w.logger)
			if err != nil {
				w.logger.Error().Err(err).Msgf("Failed to get workflow runs for workflow %s", workflow)
				return err
			}
			for _, run := range workflowRuns.WorkflowRuns {
				if run.GetConclusion() != "success" {
					w.logger.Debug().Msgf("Workflow %s has not completed successfully yet", workflow)
					return nil
				}
			}
		}
		prNumber := pullRequest.GetNumber()
		w.logger.Info().Msgf("Posting command '%s' on PR #%d", stage.Command, prNumber)

		if err := commentOnPullRequest(ctx, w.client, w.owner, w.repo, prNumber, stage.Command, w.logger); err != nil {
			w.logger.Error().Err(err).Msgf("Failed to post command on PR #%d", prNumber)
			// Continue with other PRs even if one fails
			continue
		}
	}

	return nil
}
