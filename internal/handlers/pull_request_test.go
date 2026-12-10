package handlers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ariane/internal/config"
	"github.com/google/go-github/v92/github"
	"github.com/gregjones/httpcache"
	"github.com/palantir/go-githubapp/githubapp"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func TestPRHandle_IsInvalidBot(t *testing.T) {
	oldconfigGetArianeConfigFromRepository := configGetArianeConfigFromRepository
	defer func() { configGetArianeConfigFromRepository = oldconfigGetArianeConfigFromRepository }()

	configGetArianeConfigFromRepository = mockGetArianeConfigFromRepository

	mockServer := setMockServerPullRequest()
	defer mockServer.Close()
	mockURL := new(mockServer.URL + "/")
	client, err := github.NewClient(github.WithURLs(mockURL, mockURL))
	if err != nil {
		t.Fatalf("Failed to create GitHub client: %v", err)
	}

	mockCtrl := gomock.NewController(t)
	mockClientCreator := NewMockClientCreator(mockCtrl)
	mockClientCreator.EXPECT().NewInstallationClient(int64(0)).Return(client, nil)

	handler := &PullRequestHandler{
		ClientCreator:    mockClientCreator,
		RunDelay:         time.Second,
		MaxRetryAttempts: config.DefaultMaxRetryAttempts,
	}

	payload := []byte(`{
  "action": "synchronize",
  "number": 101,
  "pull_request": {
    "number": 201,
    "state": "open",
    "title": "title",
    "user": {
      "login": "other[bot]"
    }
  },
  "repository": {
    "id": 1,
    "name": "repo",
    "full_name": "owner/repo",
    "owner": {
      "login": "owner",
      "type": "Organization",
      "user_view_type": "public",
      "site_admin": false
    }
  }
}`)

	err = handler.Handle(context.Background(), "pull_request", "deliveryID", payload)
	assert.Error(t, err)
}

func TestPRHandle_IsValidBot(t *testing.T) {
	oldconfigGetArianeConfigFromRepository := configGetArianeConfigFromRepository
	defer func() { configGetArianeConfigFromRepository = oldconfigGetArianeConfigFromRepository }()

	configGetArianeConfigFromRepository = mockGetArianeConfigFromRepository

	mockServer := setMockServerPullRequest()
	defer mockServer.Close()
	mockURL := new(mockServer.URL + "/")
	client, err := github.NewClient(github.WithURLs(mockURL, mockURL))
	if err != nil {
		t.Fatalf("Failed to create GitHub client: %v", err)
	}

	mockCtrl := gomock.NewController(t)
	mockClientCreator := NewMockClientCreator(mockCtrl)
	mockClientCreator.EXPECT().NewInstallationClient(int64(0)).Return(client, nil)

	handler := &PullRequestHandler{
		ClientCreator:    mockClientCreator,
		RunDelay:         time.Second,
		MaxRetryAttempts: config.DefaultMaxRetryAttempts,
	}

	payload := []byte(`{
  "action": "synchronize",
  "number": 201,
  "pull_request": {
    "number": 101,
    "state": "open",
    "title": "title",
    "user": {
      "login": "owner[bot]"
    }
  },
  "repository": {
    "id": 1,
    "name": "repo",
    "full_name": "owner/repo",
    "owner": {
      "login": "owner",
      "type": "Organization",
      "user_view_type": "public",
      "site_admin": false
    }
  }
}`)

	err = handler.Handle(context.Background(), "pull_request", "deliveryID", payload)
	assert.NoError(t, err)
}

func TestPRHandle_TrustedAuthor(t *testing.T) {
	oldconfigGetArianeConfigFromRepository := configGetArianeConfigFromRepository
	defer func() { configGetArianeConfigFromRepository = oldconfigGetArianeConfigFromRepository }()

	configGetArianeConfigFromRepository = mockGetArianeConfigFromRepository

	mockServer := setMockServerPullRequest()
	defer mockServer.Close()
	mockURL := new(mockServer.URL + "/")
	client, err := github.NewClient(github.WithURLs(mockURL, mockURL))
	if err != nil {
		t.Fatalf("Failed to create GitHub client: %v", err)
	}

	mockCtrl := gomock.NewController(t)
	mockClientCreator := NewMockClientCreator(mockCtrl)
	mockClientCreator.EXPECT().NewInstallationClient(int64(0)).Return(client, nil)

	handler := &PullRequestHandler{
		ClientCreator:    mockClientCreator,
		RunDelay:         time.Second,
		MaxRetryAttempts: config.DefaultMaxRetryAttempts,
	}

	payload := []byte(`{
  "action": "synchronize",
  "number": 301,
  "pull_request": {
    "number": 301,
    "state": "open",
    "title": "title",
    "user": {
      "login": "owner"
    }
  },
  "repository": {
    "id": 1,
    "name": "repo",
    "full_name": "owner/repo",
    "owner": {
      "login": "owner",
      "type": "Organization",
      "user_view_type": "public",
      "site_admin": false
    }
  }
}`)

	err = handler.Handle(context.Background(), "pull_request", "deliveryID", payload)
	assert.NoError(t, err)
}

func TestPRHandle_UntrustedAuthor(t *testing.T) {
	oldconfigGetArianeConfigFromRepository := configGetArianeConfigFromRepository
	defer func() { configGetArianeConfigFromRepository = oldconfigGetArianeConfigFromRepository }()

	configGetArianeConfigFromRepository = mockGetArianeConfigFromRepository

	mockServer := setMockServerPullRequest()
	defer mockServer.Close()
	mockURL := new(mockServer.URL + "/")
	client, err := github.NewClient(github.WithURLs(mockURL, mockURL))
	if err != nil {
		t.Fatalf("Failed to create GitHub client: %v", err)
	}

	mockCtrl := gomock.NewController(t)
	mockClientCreator := NewMockClientCreator(mockCtrl)
	mockClientCreator.EXPECT().NewInstallationClient(int64(0)).Return(client, nil)

	handler := &PullRequestHandler{
		ClientCreator:    mockClientCreator,
		RunDelay:         time.Second,
		MaxRetryAttempts: config.DefaultMaxRetryAttempts,
	}

	payload := []byte(`{
  "action": "synchronize",
  "number": 401,
  "pull_request": {
    "number": 401,
    "state": "open",
    "title": "title",
    "user": {
      "login": "untrustedauthor"
    }
  },
  "repository": {
    "id": 1,
    "name": "repo",
    "full_name": "owner/repo",
    "owner": {
      "login": "owner",
      "type": "Organization",
      "user_view_type": "public",
      "site_admin": false
    }
  }
}`)

	err = handler.Handle(context.Background(), "pull_request", "deliveryID", payload)
	assert.Error(t, err)
}

// markerCalls records what a pendingMarkerMux was asked to do with the pending marker.
type markerCalls struct {
	listed  bool
	removed bool
}

// pendingMarkerMux serves a PR whose comment 55 carries a pending marker left by Ariane,
// and records the calls made against that marker.
func pendingMarkerMux(t *testing.T, comments []*github.IssueComment, calls *markerCalls) *http.ServeMux {
	t.Helper()

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/pulls/101", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(&github.PullRequest{
			Number: new(101),
			State:  new("open"),
			User:   &github.User{Login: new("owner[bot]")},
			Head: &github.PullRequestBranch{
				Ref:  new("pr/owner/mybugfix"),
				SHA:  new("mock-sha"),
				Repo: &github.Repository{Owner: &github.User{Login: new("owner")}, Name: new("repo")},
			},
			Base: &github.PullRequestBranch{Ref: new("main")},
		})
	})
	mux.HandleFunc("/repos/owner/repo/issues/101/comments", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(comments)
	})
	mux.HandleFunc("/repos/owner/repo/issues/comments/55/reactions", func(w http.ResponseWriter, r *http.Request) {
		calls.listed = true
		_ = json.NewEncoder(w).Encode([]*github.Reaction{
			{ID: new(int64(99)), User: &github.User{Login: new(testAppBotLogin)}},
		})
	})
	mux.HandleFunc("/repos/owner/repo/issues/comments/55/reactions/99", func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodDelete, r.Method)
		calls.removed = true
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /repos/owner/repo/issues/101/reactions", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(&github.Reaction{ID: new(int64(1))})
	})
	return mux
}

func TestClearPendingTriggerMarkers(t *testing.T) {
	testCases := []struct {
		name            string
		comment         *github.IssueComment
		expectedListed  bool
		expectedRemoved bool
	}{
		{
			name:            "pending command",
			comment:         &github.IssueComment{ID: new(int64(55)), Body: new("/test")},
			expectedListed:  true,
			expectedRemoved: true,
		},
		{
			name:            "comment that only mentions a command",
			comment:         &github.IssueComment{ID: new(int64(55)), Body: new("we should /test this")},
			expectedRemoved: false,
		},
		{
			name:            "unrelated comment",
			comment:         &github.IssueComment{ID: new(int64(55)), Body: new("looks good to me")},
			expectedRemoved: false,
		},
		{
			// The reaction summary rules the comment out on its own.
			name: "command carrying no thumbs up at all",
			comment: &github.IssueComment{
				ID:        new(int64(55)),
				Body:      new("/test"),
				Reactions: &github.Reactions{PlusOne: new(0)},
			},
			expectedRemoved: false,
		},
		{
			name: "command carrying a thumbs up",
			comment: &github.IssueComment{
				ID:        new(int64(55)),
				Body:      new("/test"),
				Reactions: &github.Reactions{PlusOne: new(1)},
			},
			expectedListed:  true,
			expectedRemoved: true,
		},
	}

	arianeConfig, err := mockGetArianeConfigFromRepositoryWithFeedback(false, false)(nil, context.Background(), "owner", "repo", "main")
	if err != nil {
		t.Fatalf("Failed to build Ariane config: %v", err)
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var calls markerCalls
			mux := pendingMarkerMux(t, []*github.IssueComment{tc.comment}, &calls)
			server := httptest.NewServer(mux)
			defer server.Close()

			mockURL := new(server.URL + "/")
			client, err := github.NewClient(github.WithURLs(mockURL, mockURL))
			if err != nil {
				t.Fatalf("Failed to create GitHub client: %v", err)
			}

			commenter := NewGithubCommenter(client, "owner", "repo", zerolog.Nop())
			err = clearPendingTriggerMarkers(context.Background(), client, commenter, arianeConfig, "owner", "repo", 101, testAppBotLogin, zerolog.Nop())
			assert.NoError(t, err)
			assert.Equal(t, tc.expectedListed, calls.listed, "reaction lookup")
			assert.Equal(t, tc.expectedRemoved, calls.removed, "marker removal")
		})
	}
}

func TestPRHandle_PendingMarkersClearedOnlyOnPush(t *testing.T) {
	testCases := []struct {
		name            string
		action          string
		expectedRemoved bool
	}{
		{name: "new commits pushed", action: "synchronize", expectedRemoved: true},
		{name: "pull request opened", action: "opened", expectedRemoved: false},
		{name: "pull request reopened", action: "reopened", expectedRemoved: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			oldconfigGetArianeConfigFromRepository := configGetArianeConfigFromRepository
			defer func() { configGetArianeConfigFromRepository = oldconfigGetArianeConfigFromRepository }()
			configGetArianeConfigFromRepository = mockGetArianeConfigFromRepositoryWithFeedback(false, false)

			var calls markerCalls
			comments := []*github.IssueComment{{ID: new(int64(55)), Body: new("/test")}}
			server := httptest.NewServer(pendingMarkerMux(t, comments, &calls))
			defer server.Close()

			mockURL := new(server.URL + "/")
			client, err := github.NewClient(github.WithURLs(mockURL, mockURL))
			if err != nil {
				t.Fatalf("Failed to create GitHub client: %v", err)
			}

			mockClientCreator := NewMockClientCreator(gomock.NewController(t))
			mockClientCreator.EXPECT().NewInstallationClient(int64(0)).Return(client, nil)

			handler := &PullRequestHandler{
				ClientCreator:    mockClientCreator,
				RunDelay:         time.Second,
				MaxRetryAttempts: config.DefaultMaxRetryAttempts,
				AppBotLogin:      testAppBotLogin,
			}

			payload := []byte(`{
  "action": "` + tc.action + `",
  "number": 101,
  "pull_request": {
    "number": 101,
    "state": "open",
    "title": "title",
    "user": {
      "login": "owner[bot]"
    }
  },
  "repository": {
    "id": 1,
    "name": "repo",
    "full_name": "owner/repo",
    "owner": {
      "login": "owner",
      "type": "Organization"
    }
  }
}`)

			assert.NoError(t, handler.Handle(context.Background(), "pull_request", "deliveryID", payload))
			assert.Equal(t, tc.expectedRemoved, calls.removed)
		})
	}
}

func TestPRHandle_SynchronizeWaitsForWebhookHead(t *testing.T) {
	const installationID int64 = 123
	const previousSHA = "previous-head"
	const pushedSHA = "pushed-head"

	tests := []struct {
		name        string
		after       *string
		webhookHead string
		heads       []string
		wantProcess bool
		nextHead    string
	}{
		{
			name:        "after takes precedence over the pull request head",
			after:       new(pushedSHA),
			webhookHead: previousSHA,
			heads:       []string{previousSHA, pushedSHA},
			wantProcess: true,
		},
		{
			name:        "falls back to the pull request head when after is missing",
			webhookHead: pushedSHA,
			heads:       []string{previousSHA, pushedSHA},
			wantProcess: true,
		},
		{
			name:        "REST still returns the previous head",
			after:       new(pushedSHA),
			webhookHead: pushedSHA,
			heads:       []string{previousSHA, previousSHA},
			nextHead:    pushedSHA,
		},
		{
			name:        "a later push supersedes the event",
			after:       new(pushedSHA),
			webhookHead: pushedSHA,
			heads:       []string{"later-head"},
		},
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate test app key: %v", err)
	}
	privateKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	oldGetConfig := configGetArianeConfigFromRepository
	t.Cleanup(func() { configGetArianeConfigFromRepository = oldGetConfig })
	configGetArianeConfigFromRepository = func(*github.Client, context.Context, string, string, string) (*config.ArianeConfig, error) {
		return &config.ArianeConfig{
			Triggers: map[string]config.TriggerConfig{
				"/default": {Workflows: []string{"build.yaml"}},
				"/test":    {Workflows: []string{"test.yaml"}, DependsOn: []string{"build.yaml"}},
			},
		}, nil
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			originHeads := append([]string{previousSHA}, tt.heads...)
			if tt.nextHead != "" {
				originHeads = append(originHeads, tt.nextHead)
			}
			var (
				mu              sync.Mutex
				reads           int
				calls           markerCalls
				checkedHeads    []string
				dispatchedHeads []any
			)
			comments := []*github.IssueComment{{ID: new(int64(55)), Body: new("/test")}}
			mux := pendingMarkerMux(t, comments, &calls)
			mux.HandleFunc("POST /app/installations/{id}/access_tokens", func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(&github.InstallationToken{
					Token:     new("test-token"),
					ExpiresAt: &github.Timestamp{Time: time.Now().Add(time.Hour)},
				})
			})
			mux.HandleFunc("GET /repos/owner/repo/pulls/101", func(w http.ResponseWriter, r *http.Request) {
				head := originHeads[min(reads, len(originHeads)-1)]
				reads++
				w.Header().Set("Cache-Control", "private, max-age=60, s-maxage=60")
				_ = json.NewEncoder(w).Encode(&github.PullRequest{
					Number: new(101),
					State:  new("open"),
					User:   &github.User{Login: new("owner[bot]")},
					Head: &github.PullRequestBranch{
						SHA: new(head),
						Ref: new("pr/owner/mybugfix"),
						Repo: &github.Repository{
							Owner: &github.User{Login: new("owner")},
							Name:  new("repo"),
						},
					},
					Base: &github.PullRequestBranch{Ref: new("main")},
				})
			})
			mux.HandleFunc("GET /repos/owner/repo/pulls/101/files", func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode([]github.CommitFile{{Filename: new("README.md")}})
			})
			mux.HandleFunc("GET /repos/owner/repo/actions/workflows/build.yaml/runs", func(w http.ResponseWriter, r *http.Request) {
				sha := r.URL.Query().Get("head_sha")
				checkedHeads = append(checkedHeads, sha)
				runs := &github.WorkflowRuns{}
				if sha != pushedSHA {
					runs.WorkflowRuns = []*github.WorkflowRun{{Status: new("completed"), Conclusion: new("success")}}
				}
				_ = json.NewEncoder(w).Encode(runs)
			})
			mux.HandleFunc("POST /repos/owner/repo/actions/workflows/build.yaml/dispatches", func(w http.ResponseWriter, r *http.Request) {
				var dispatch github.CreateWorkflowDispatchEventRequest
				if assert.NoError(t, json.NewDecoder(r.Body).Decode(&dispatch)) {
					dispatchedHeads = append(dispatchedHeads, dispatch.Inputs["SHA"])
				}
				w.WriteHeader(http.StatusNoContent)
			})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				mux.ServeHTTP(w, r)
			}))
			defer server.Close()

			// Use the same installation client and HTTP cache configuration as main.
			appConfig := githubapp.Config{V3APIURL: server.URL}
			appConfig.App.IntegrationID = 1
			appConfig.App.PrivateKey = string(privateKey)
			creator, err := githubapp.NewDefaultCachingClientCreator(appConfig,
				githubapp.WithClientCaching(false, func() httpcache.Cache { return httpcache.NewMemoryCache() }),
			)
			if err != nil {
				t.Fatalf("Failed to create GitHub client factory: %v", err)
			}
			client, err := creator.NewInstallationClient(installationID)
			if err != nil {
				t.Fatalf("Failed to create GitHub installation client: %v", err)
			}

			// Prime the cache and prove that an ordinary second lookup reuses it.
			for range 2 {
				pr, _, err := client.PullRequests.Get(t.Context(), "owner", "repo", 101)
				if err != nil {
					t.Fatalf("Failed to fetch pull request: %v", err)
				}
				assert.Equal(t, previousSHA, pr.GetHead().GetSHA())
			}
			mu.Lock()
			assert.Equal(t, 1, reads, "ordinary lookups should share a cached response")
			mu.Unlock()

			handler := &PullRequestHandler{
				ClientCreator:    creator,
				MaxRetryAttempts: len(tt.heads) - 1,
				AppBotLogin:      testAppBotLogin,
			}
			payload, err := json.Marshal(&github.PullRequestEvent{
				Action: new("synchronize"),
				Before: new(previousSHA),
				After:  tt.after,
				PullRequest: &github.PullRequest{
					Number: new(101),
					Head:   &github.PullRequestBranch{SHA: new(tt.webhookHead)},
				},
				Repo:         &github.Repository{Owner: &github.User{Login: new("owner")}, Name: new("repo")},
				Installation: &github.Installation{ID: new(installationID)},
			})
			if err != nil {
				t.Fatalf("Failed to encode synchronize event: %v", err)
			}

			logWriter := &LogWriter{}
			logger := zerolog.New(logWriter).Level(zerolog.WarnLevel)
			assert.NoError(t, handler.Handle(logger.WithContext(t.Context()), "pull_request", "deliveryID", payload))
			mu.Lock()
			assert.Equal(t, 1+len(tt.heads), reads, "each synchronize lookup should reach GitHub")
			assert.Equal(t, tt.wantProcess, calls.listed, "pending marker lookup")
			assert.Equal(t, tt.wantProcess, calls.removed, "pending marker removal")
			if tt.wantProcess {
				assert.Equal(t, []string{pushedSHA}, checkedHeads)
				assert.Equal(t, []any{pushedSHA}, dispatchedHeads)
			} else {
				assert.Empty(t, checkedHeads)
				assert.Empty(t, dispatchedHeads)
				assert.Contains(t, logWriter.String(), "Skipping PR update because the fetched head did not match the webhook")
				assert.NotContains(t, logWriter.String(), `"level":"error"`)
			}
			mu.Unlock()

			if tt.nextHead != "" {
				// GitHub has caught up since the skipped event. An ordinary lookup,
				// such as the one used for /test, should see the new head.
				pr, _, err := client.PullRequests.Get(t.Context(), "owner", "repo", 101)
				if err != nil {
					t.Fatalf("Failed to fetch pull request after skipped synchronize: %v", err)
				}
				assert.Equal(t, tt.nextHead, pr.GetHead().GetSHA())
				mu.Lock()
				assert.Equal(t, 2+len(tt.heads), reads, "the ordinary lookup should reach GitHub after the skipped event")
				mu.Unlock()
			}
		})
	}
}

func setMockServerPullRequest() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/pulls/{number}", func(w http.ResponseWriter, r *http.Request) {

		number := r.PathValue("number")
		username := "owner"

		switch number {
		case "101":
			username = "owner[bot]"
		case "201":
			username = "other[bot]"
		case "301":
			username = "trustedauthor"
		case "401":
			username = "untrustedauthor"

		}
		pr := &github.PullRequest{
			User:  &github.User{Login: new(username)},
			State: new("open"),
			Head: &github.PullRequestBranch{
				Ref: new("pr/owner/mybugfix"),
				SHA: new("mock-sha"),
				Repo: &github.Repository{
					Owner: &github.User{Login: new("owner")},
					Name:  new("repo"),
				},
			},
			Base: &github.PullRequestBranch{
				Ref: new("main"),
			},
		}
		if err := json.NewEncoder(w).Encode(pr); err != nil {
			http.Error(w, "setMockServer: could not encode the PR payload in JSON for the HTTP response.", http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("/orgs/owner/teams/organization-members/memberships/{author}", func(w http.ResponseWriter, r *http.Request) {
		author := r.PathValue("author")
		var membership *github.Membership

		switch author {
		case "trustedauthor":
			membership = &github.Membership{
				State: new("active"),
			}
		case "unknownauthor":
			membership = &github.Membership{
				State: new("pending"),
			}
		}

		if err := json.NewEncoder(w).Encode(membership); err != nil {
			http.Error(w, "setMockServer: could not encode the membership payload in JSON for the HTTP response.", http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("POST /repos/owner/repo/issues/{number}/reactions", func(w http.ResponseWriter, r *http.Request) {
		// https://docs.github.com/en/rest/reactions/reactions?apiVersion=2022-11-28#create-reaction-for-an-issue-comment
		reaction := &github.Reaction{
			ID:      new(int64(1)),
			Content: new(r.PostFormValue("content")),
		}
		if err := json.NewEncoder(w).Encode(reaction); err != nil {
			http.Error(w, "setMockServer: could not encode the reaction payload in JSON for the HTTP response.", http.StatusInternalServerError)
		}
	})

	mux.HandleFunc("/repos/owner/repo/pulls/{number}/files", func(w http.ResponseWriter, r *http.Request) {
		files := []*github.CommitFile{
			{Filename: new("test.go")},
		}
		_ = json.NewEncoder(w).Encode(files)
	})

	return httptest.NewServer(mux)
}
