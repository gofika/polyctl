package gcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"google.golang.org/api/googleapi"

	"github.com/gofika/polyctl/internal/platform"
)

// The managed services (Cloud SQL, Memorystore) are read live, like disks
// and snapshots: they are not kept in the inventory.
//
// Their APIs count each request against a project, the quota project. A
// service account brings its own. The credentials of a person bring the
// project of the OAuth client they logged in with, in which these APIs are
// not enabled: such a request names the project it is about instead
// (asProject), which needs the API enabled there and the permission
// serviceusage.services.use on it.

// managedAPI names the API of a managed service in errors.
type managedAPI struct {
	// name is how Google Cloud calls the API, service the name it is
	// enabled by.
	name, service string
	// perms are examples of the permissions its commands need.
	perms string
}

var (
	apiCloudSQL = managedAPI{name: "Cloud SQL Admin API", service: "sqladmin.googleapis.com",
		perms: "cloudsql.instances.list, cloudsql.instances.get, cloudsql.backupRuns.list, ..."}
	apiMemorystore = managedAPI{name: "Memorystore for Redis API", service: "redis.googleapis.com",
		perms: "redis.instances.list, redis.instances.get, redis.clusters.list, ..."}
)

// quotaProjectHeader names the project a request is counted against.
const quotaProjectHeader = "X-Goog-User-Project"

// headerCall is a generated API call, as far as asProject needs it.
type headerCall interface{ Header() http.Header }

// asProject makes a request of the credentials of a person count against
// the project of c, the one the request is about.
func (c *client) asProject(call headerCall) {
	if c.userCreds {
		call.Header().Set(quotaProjectHeader, c.project)
	}
}

// userCredentials reports whether a credentials file (Application Default
// Credentials) is that of a person: gcloud writes "authorized_user" for
// one, "service_account" and others for the rest.
func userCredentials(file []byte) bool {
	var f struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(file, &f) == nil && f.Type == "authorized_user"
}

// managedErr maps an error of a managed service to the platform sentinels:
// 401 and 403 are authentication errors, with what the project lacks (the
// API, the right to count requests against it, a permission), except quota
// errors, which stay general failures; 404 is "not found".
func (c *client) managedErr(api managedAPI, err error) error {
	if err == nil {
		return nil
	}
	var ge *googleapi.Error
	if !errors.As(err, &ge) {
		return mapErr(err)
	}
	if isCapacity(googleReason(err)) || isCapacityMessage(ge.Message) {
		return fmt.Errorf("%w (%s)", err, quotaHint)
	}
	switch ge.Code {
	case http.StatusForbidden:
		switch {
		case isAPIDisabled(err):
			// A service account's requests are counted against its own
			// project, which needs the API as well.
			where := "project " + c.project
			if !c.userCreds {
				where += ", or in the project of the service account"
			}
			return fmt.Errorf("%w: the %s (%s) is not enabled in %s, or its billing is off: enable it in Google Cloud under APIs & Services, then run this again: %w",
				platform.ErrUnauthorized, api.name, api.service, where, err)
		case slices.Contains(append(detailReasons(ge), googleReason(err)), "USER_PROJECT_DENIED"):
			return fmt.Errorf("%w: the login may not count its requests against project %s: it needs the role Service Usage Consumer (serviceusage.services.use) there: %w",
				platform.ErrUnauthorized, c.project, err)
		}
		return fmt.Errorf("%w: the credentials lack a permission of the %s in project %s (%s): %w", platform.ErrUnauthorized, api.name, c.project, api.perms, err)
	}
	return mapErr(err)
}
