package gcp

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"

	"google.golang.org/api/redis/v1"
	"google.golang.org/api/sqladmin/v1"
)

// managedFake emulates the slices of the Cloud SQL Admin API and of the
// Memorystore for Redis API the sql and redis commands use, in memory.
type managedFake struct {
	redisInstances map[string][]*redis.Instance // project
	redisClusters  map[string][]*redis.Cluster  // project
	// noClusters refuses the list of clusters.
	noClusters bool
	// sqlUnreachable are regions the lists of Cloud SQL instances and of
	// backups leave out.
	sqlUnreachable []string
	// sqlOps are the operations a list gives, oldest first.
	sqlOps []*sqladmin.Operation
	// opPolls is how many reads of an operation find it still running.
	opPolls int
	// sqlSmallestGB is the smallest size of a disk that is shrunk.
	sqlSmallestGB int64
	sqlInstances  map[string]*sqladmin.DatabaseInstance // project/name
	sqlRuns       map[string][]*sqladmin.BackupRun      // project/instance
	sqlBackups    map[string][]*sqladmin.Backup         // project
	// quota records the X-Goog-User-Project header of each request ("" for
	// none).
	quota []string
	// patches are the bodies of the instance patches, in order. opError
	// makes the next operation end with that error; backupStatus is how
	// an on-demand backup ends (SUCCESSFUL unless set). ops are the
	// operations by name.
	patches      []string
	opError      string
	backupStatus string
	// noBackupContext leaves the id of the backup out of its operation.
	noBackupContext bool
	ops             map[string]*sqladmin.Operation
	nextID          int64
	// restores are the bodies of the restore and clone requests, each
	// after the name of the instance in its path; overwritten are the
	// instances a restore was sent to that existed.
	restores    []string
	overwritten []string
	// refuse, when set, answers a request with an error (nil: it is served).
	refuse func(sqlRequest) *fakeErr
	// sent are the writes, in order.
	sent         []sqlRequest
	sqlDatabases map[string][]*sqladmin.Database // project/instance
	sqlUsers     map[string][]*sqladmin.User     // project/instance
	// flagVersions are the versions the flags were asked of, in order;
	// noTiers refuses the list of tiers.
	noTiers bool
	// noFlags refuses the list of flags.
	flagVersions []string
	noFlags      bool
}

// state returns the managed resources of the fake; the caller holds the
// lock, or the fake is not serving yet.
func (f *fakeCompute) state() *managedFake {
	if f.managed == nil {
		f.managed = &managedFake{sqlInstances: map[string]*sqladmin.DatabaseInstance{}, sqlRuns: map[string][]*sqladmin.BackupRun{},
			redisInstances: map[string][]*redis.Instance{}, redisClusters: map[string][]*redis.Cluster{},
			sqlBackups: map[string][]*sqladmin.Backup{}, sqlDatabases: map[string][]*sqladmin.Database{}, sqlUsers: map[string][]*sqladmin.User{}, ops: map[string]*sqladmin.Operation{}, nextID: 1700000000100}
	}
	return f.managed
}

// addSQL puts a Cloud SQL instance into the fake: a MySQL primary in
// us-central1 with a private address, backed up daily, unless in says
// otherwise.
func (f *fakeCompute) addSQL(project string, in *sqladmin.DatabaseInstance) *sqladmin.DatabaseInstance {
	f.mu.Lock()
	defer f.mu.Unlock()
	in.Project = project
	if in.Region == "" {
		in.Region, in.GceZone = "us-central1", "us-central1-a"
	}
	if in.DatabaseVersion == "" {
		in.DatabaseVersion = "MYSQL_8_4"
	}
	if in.State == "" {
		in.State = sqlRunnable
	}
	if in.InstanceType == "" {
		in.InstanceType = "CLOUD_SQL_INSTANCE"
	}
	if in.Settings == nil {
		in.Settings = &sqladmin.Settings{Tier: "db-custom-2-7680", AvailabilityType: "ZONAL", DataDiskSizeGb: 100, DataDiskType: "PD_SSD",
			BackupConfiguration: &sqladmin.BackupConfiguration{Enabled: true, StartTime: "18:00", BinaryLogEnabled: true, TransactionLogRetentionDays: 7,
				BackupRetentionSettings: &sqladmin.BackupRetentionSettings{RetainedBackups: 7, RetentionUnit: "COUNT"}}}
	}
	f.state().sqlInstances[project+"/"+in.Name] = in
	return in
}

// addSQLRun records a backup run of an instance of project proj, and the
// backup of the project that goes with it.
func (f *fakeCompute) addSQLRun(instance string, id int64, typ, status, started string) *sqladmin.BackupRun {
	f.mu.Lock()
	defer f.mu.Unlock()
	run := &sqladmin.BackupRun{Id: id, Instance: instance, Type: typ, Status: status, StartTime: started, EndTime: started, Location: "us",
		MaxChargeableBytes: 3 << 30}
	m := f.state()
	m.sqlRuns["proj/"+instance] = append(m.sqlRuns["proj/"+instance], run)
	m.sqlBackups["proj"] = append(m.sqlBackups["proj"], &sqladmin.Backup{Name: "projects/proj/backups/b" + itoa(id), Instance: instance,
		BackupRun: "projects/proj/instances/" + instance + "/backupRuns/" + itoa(id), Type: typ, State: status})
	return run
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// handleManaged serves /v1/projects/<project>/...: parts are the path
// elements from the project on. serve holds the lock.
func (f *fakeCompute) handleManaged(w http.ResponseWriter, r *http.Request, parts []string) {
	m := f.state()
	m.quota = append(m.quota, r.Header.Get(quotaProjectHeader))
	project, rest := parts[0], parts[1:]
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	req := sqlRequest{r.Method, strings.Join(rest, "/"), strings.TrimSpace(string(body))}
	if r.Method != http.MethodGet {
		m.sent = append(m.sent, req)
	}
	if m.refuse != nil {
		if e := m.refuse(req); e != nil {
			apiError(w, *e)
			return
		}
	}
	switch {
	case r.Method == http.MethodGet && len(rest) == 3 && rest[0] == "locations":
		f.handleRedis(w, project, rest[1], rest[2])
	case r.Method == http.MethodGet && len(rest) == 1 && rest[0] == "instances":
		out := []*sqladmin.DatabaseInstance{}
		for key, in := range m.sqlInstances {
			if strings.HasPrefix(key, project+"/") {
				out = append(out, in)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		res := &sqladmin.InstancesListResponse{Items: out}
		for _, region := range m.sqlUnreachable {
			res.Items = slices.DeleteFunc(res.Items, func(in *sqladmin.DatabaseInstance) bool { return in.Region == region })
			res.Warnings = append(res.Warnings, &sqladmin.ApiWarning{Code: sqlRegionUnreachable, Region: region})
		}
		writeJSONStatus(w, 200, res)
	case r.Method == http.MethodGet && len(rest) == 2 && rest[0] == "instances":
		in := m.sqlInstances[project+"/"+rest[1]]
		if in == nil {
			apiError(w, fakeErr{404, "instanceDoesNotExist", "The Cloud SQL instance does not exist."})
			return
		}
		writeJSONStatus(w, 200, in)
	case r.Method == http.MethodGet && len(rest) == 3 && rest[0] == "instances" && rest[2] == "backupRuns":
		if m.sqlInstances[project+"/"+rest[1]] == nil {
			apiError(w, fakeErr{404, "instanceDoesNotExist", "The Cloud SQL instance does not exist."})
			return
		}
		writeJSONStatus(w, 200, &sqladmin.BackupRunsListResponse{Items: m.sqlRuns[project+"/"+rest[1]]})
	case r.Method == http.MethodGet && len(rest) == 1 && rest[0] == "backups":
		instance := strings.TrimPrefix(r.URL.Query().Get("filter"), "instance:")
		out := []*sqladmin.Backup{}
		for _, b := range m.sqlBackups[project] {
			if instance == "" || b.Instance == instance {
				out = append(out, b)
			}
		}
		res := &sqladmin.ListBackupsResponse{Backups: out}
		for _, region := range m.sqlUnreachable {
			res.Warnings = append(res.Warnings, &sqladmin.ApiWarning{Code: sqlRegionUnreachable, Region: region})
		}
		writeJSONStatus(w, 200, res)
	case r.Method == http.MethodPatch && len(rest) == 2 && rest[0] == "instances":
		key := project + "/" + rest[1]
		in := m.sqlInstances[key]
		if in == nil {
			apiError(w, fakeErr{404, "instanceDoesNotExist", "The Cloud SQL instance does not exist."})
			return
		}
		body, _ := io.ReadAll(r.Body)
		m.patches = append(m.patches, string(body))
		merged, err := mergeJSON(in, body)
		if err != nil {
			f.t.Errorf("patch of %s: %v", key, err)
		}
		next := &sqladmin.DatabaseInstance{}
		if err := json.Unmarshal(merged, next); err != nil {
			f.t.Errorf("patch of %s: %v", key, err)
		}
		if next.Settings.SettingsVersion != in.Settings.SettingsVersion {
			apiError(w, fakeErr{412, "conditionNotMet", "Precondition check failed."})
			return
		}
		m.sqlInstances[key] = next
		op := m.newOp(project)
		op.OperationType, op.TargetId = "UPDATE", rest[1]
		m.ops[project+"/"+op.Name].OperationType, m.ops[project+"/"+op.Name].TargetId = "UPDATE", rest[1]
		m.sqlOps = append(m.sqlOps, m.ops[project+"/"+op.Name])
		writeJSONStatus(w, 200, op)
	case r.Method == http.MethodPost && len(rest) == 3 && rest[0] == "instances" && rest[2] == "backupRuns":
		if m.sqlInstances[project+"/"+rest[1]] == nil {
			apiError(w, fakeErr{404, "instanceDoesNotExist", "The Cloud SQL instance does not exist."})
			return
		}
		var req sqladmin.BackupRun
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.nextID++
		status := m.backupStatus
		if status == "" {
			status = sqlBackupSuccessful
		}
		run := &sqladmin.BackupRun{Id: m.nextID, Instance: rest[1], Type: sqlBackupOnDemand, Status: status, Description: req.Description,
			StartTime: "2026-01-02T03:04:05.000Z", EndTime: "2026-01-02T03:05:05.000Z", EnqueuedTime: "2026-01-02T03:04:00.000Z", Location: "us"}
		if status == sqlBackupFailed {
			run.Error = &sqladmin.OperationError{Code: "INTERNAL_ERROR", Message: "the backup could not be taken"}
		}
		m.sqlRuns[project+"/"+rest[1]] = append(m.sqlRuns[project+"/"+rest[1]], run)
		op := m.newOp(project)
		if !m.noBackupContext {
			op.BackupContext = &sqladmin.BackupContext{BackupId: run.Id}
			m.ops[project+"/"+op.Name].BackupContext = op.BackupContext
		}
		writeJSONStatus(w, 200, op)
	case r.Method == http.MethodGet && len(rest) == 4 && rest[0] == "instances" && rest[2] == "backupRuns":
		for _, run := range m.sqlRuns[project+"/"+rest[1]] {
			if itoa(run.Id) == rest[3] {
				writeJSONStatus(w, 200, run)
				return
			}
		}
		apiError(w, fakeErr{404, "notFound", "The backup run does not exist."})
	case r.Method == http.MethodPost && len(rest) == 3 && rest[0] == "instances" && rest[2] == "restoreBackup":
		body, _ := io.ReadAll(r.Body)
		m.restores = append(m.restores, rest[1]+" "+string(body))
		var req sqladmin.InstancesRestoreBackupRequest
		_ = json.Unmarshal(body, &req)
		if m.sqlInstances[project+"/"+rest[1]] != nil {
			m.overwritten = append(m.overwritten, rest[1])
		} else if req.RestoreInstanceSettings == nil {
			apiError(w, fakeErr{404, "instanceDoesNotExist", "The Cloud SQL instance does not exist."})
			return
		}
		var source string
		for _, b := range m.sqlBackups[project] {
			if b.Name == req.Backup {
				source = b.Instance
			}
		}
		if source == "" {
			apiError(w, fakeErr{404, "notFound", "The backup does not exist."})
			return
		}
		if m.sqlInstances[project+"/"+source] != nil {
			m.copySQL(project, source, rest[1])
		} else {
			m.sqlInstances[project+"/"+rest[1]] = &sqladmin.DatabaseInstance{Name: rest[1], Project: project, State: sqlRunnable}
		}
		writeJSONStatus(w, 200, m.newOp(project))
	case r.Method == http.MethodPost && len(rest) == 3 && rest[0] == "instances" && rest[2] == "clone":
		body, _ := io.ReadAll(r.Body)
		m.restores = append(m.restores, rest[1]+" "+string(body))
		var req sqladmin.InstancesCloneRequest
		_ = json.Unmarshal(body, &req)
		switch {
		case m.sqlInstances[project+"/"+rest[1]] == nil:
			apiError(w, fakeErr{404, "instanceDoesNotExist", "The Cloud SQL instance does not exist."})
			return
		case req.CloneContext == nil || m.sqlInstances[project+"/"+req.CloneContext.DestinationInstanceName] != nil:
			apiError(w, fakeErr{409, "instanceAlreadyExists", "The Cloud SQL instance already exists."})
			return
		}
		m.copySQL(project, rest[1], req.CloneContext.DestinationInstanceName)
		writeJSONStatus(w, 200, m.newOp(project))
	case r.Method == http.MethodDelete && len(rest) == 2 && rest[0] == "instances":
		if m.sqlInstances[project+"/"+rest[1]] == nil {
			apiError(w, fakeErr{404, "instanceDoesNotExist", "The Cloud SQL instance does not exist."})
			return
		}
		m.leaveBackups(project, m.sqlInstances[project+"/"+rest[1]])
		delete(m.sqlInstances, project+"/"+rest[1])
		writeJSONStatus(w, 200, m.newOp(project))
	case r.Method == http.MethodDelete && len(rest) == 2 && rest[0] == "backups":
		m.sqlBackups[project] = slices.DeleteFunc(m.sqlBackups[project], func(b *sqladmin.Backup) bool { return lastSegment(b.Name) == rest[1] })
		writeJSONStatus(w, 200, m.newOp(project))
	case r.Method == http.MethodGet && len(rest) == 2 && rest[0] == "operations":
		op := m.ops[project+"/"+rest[1]]
		if op == nil {
			apiError(w, fakeErr{404, "operationDoesNotExist", "The operation does not exist."})
			return
		}
		done := *op
		if done.Status = sqlOpDone; m.opPolls > 0 {
			m.opPolls--
			done.Status, done.Error = "RUNNING", nil
		}
		writeJSONStatus(w, 200, &done)
	default:
		if !f.handleSQLParts(w, r, project, rest) {
			http.NotFound(w, r)
		}
	}
}

// copySQL makes the instance to of project a copy of from, with an
// address of its own.
func (m *managedFake) copySQL(project, from, to string) {
	data, _ := json.Marshal(m.sqlInstances[project+"/"+from])
	in := &sqladmin.DatabaseInstance{}
	_ = json.Unmarshal(data, in)
	in.Name = to
	in.IpAddresses = []*sqladmin.IpMapping{{Type: "PRIVATE", IpAddress: "10.0.0.50"}}
	m.sqlInstances[project+"/"+to] = in
}

// newOp records an operation of project that is PENDING when it is
// returned and DONE when it is read, with opError when one is planned.
func (m *managedFake) newOp(project string) *sqladmin.Operation {
	m.nextID++
	op := &sqladmin.Operation{Name: "op-" + itoa(m.nextID), Status: "PENDING", TargetProject: project, InsertTime: "2026-01-02T03:04:00.000Z"}
	if m.opError != "" {
		op.Error = &sqladmin.OperationErrors{Errors: []*sqladmin.OperationError{{Code: "INTERNAL_ERROR", Message: m.opError}}}
		m.opError = ""
	}
	m.ops[project+"/"+op.Name] = op
	pending := *op
	pending.Error = nil
	return &pending
}

// mergeJSON applies a JSON merge patch to the JSON form of v.
func mergeJSON(v any, patch []byte) ([]byte, error) {
	cur, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var a, b map[string]any
	if err := json.Unmarshal(cur, &a); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(patch, &b); err != nil {
		return nil, err
	}
	return json.Marshal(mergeMaps(a, b))
}

func mergeMaps(a, b map[string]any) map[string]any {
	if a == nil {
		a = map[string]any{}
	}
	for k, v := range b {
		if sub, ok := v.(map[string]any); ok {
			cur, _ := a[k].(map[string]any)
			a[k] = mergeMaps(cur, sub)
			continue
		}
		a[k] = v
	}
	return a
}
