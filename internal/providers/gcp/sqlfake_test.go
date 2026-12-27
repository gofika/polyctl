package gcp

import (
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"google.golang.org/api/sqladmin/v1"
)

// sqlRequest is a write the fake Cloud SQL Admin API got: its method, the
// path from the project on, and the body.
type sqlRequest struct{ method, path, body string }

// sqlSent returns the writes sent so far, as "METHOD path body".
func (h *gcpHarness) sqlSent() []string {
	h.gce.mu.Lock()
	defer h.gce.mu.Unlock()
	var out []string
	for _, r := range h.gce.state().sent {
		out = append(out, r.method+" "+r.path+" "+r.body)
	}
	return out
}

// addSQLDatabases puts databases into an instance of project proj.
func (f *fakeCompute) addSQLDatabases(instance string, dbs ...*sqladmin.Database) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state().sqlDatabases["proj/"+instance] = append(f.state().sqlDatabases["proj/"+instance], dbs...)
}

// handleSQLParts serves what an instance holds: rest are the path elements
// after the project, starting with "instances", <instance>, <what>. It
// reports whether the request was one of those.
func (f *fakeCompute) handleSQLParts(w http.ResponseWriter, r *http.Request, project string, rest []string) bool {
	m := f.state()
	if r.Method == http.MethodGet && len(rest) == 1 && rest[0] == "operations" {
		writeJSONStatus(w, 200, m.listOps(project, r.URL.Query()))
		return true
	}
	if r.Method == http.MethodGet && len(rest) == 1 && rest[0] == "tiers" {
		if m.noTiers {
			apiError(w, fakeErr{403, "notAuthorized", "The client is not authorized to make this request."})
			return true
		}
		writeJSONStatus(w, 200, &sqladmin.TiersListResponse{Items: sqlTierList()})
		return true
	}
	if r.Method == http.MethodPost && len(rest) == 1 && rest[0] == "instances" {
		m.createSQL(w, r, project)
		return true
	}
	if len(rest) < 3 || rest[0] != "instances" {
		return false
	}
	key := project + "/" + rest[1]
	in := m.sqlInstances[key]
	if in == nil {
		apiError(w, fakeErr{404, "instanceDoesNotExist", "The Cloud SQL instance does not exist."})
		return true
	}
	body, _ := io.ReadAll(r.Body)
	if in.Settings != nil && in.Settings.ActivationPolicy == sqlStopped {
		apiError(w, fakeErr{400, "invalidState", "The instance is not running."})
		return true
	}
	op := func(typ string) {
		op := m.newOp(project)
		op.OperationType, op.TargetId = typ, rest[1]
		m.ops[project+"/"+op.Name].OperationType, m.ops[project+"/"+op.Name].TargetId = typ, rest[1]
		writeJSONStatus(w, 200, op)
	}
	switch what := rest[2]; {
	case what == "backupRuns" && r.Method == http.MethodDelete && len(rest) == 4:
		m.sqlRuns[key] = slices.DeleteFunc(m.sqlRuns[key], func(b *sqladmin.BackupRun) bool { return itoa(b.Id) == rest[3] })
		op("DELETE_BACKUP")
	case what == "getDiskShrinkConfig" && r.Method == http.MethodGet:
		// As Google's page on shrinking storage shows it.
		writeJSONStatus(w, 200, &sqladmin.SqlInstancesGetDiskShrinkConfigResponse{Kind: "sql#getDiskShrinkConfig", MinimalTargetSizeGb: m.sqlSmallestGB,
			Message: "The size of your instance's storage impacts IOPS. We recommend a buffer of at least 100 GB or 20% more than current usage, whichever is larger. The estimated operation time is\n20 minutes."})
	case what == "performDiskShrink" && r.Method == http.MethodPost:
		req := &sqladmin.PerformDiskShrinkContext{}
		_ = json.Unmarshal(body, req)
		if in.Settings.DataDiskSizeGb = req.TargetSizeGb; in.MasterInstanceName != "" {
			in.Settings.DataDiskSizeGb = m.sqlInstances[project+"/"+sqlNameOf(in.MasterInstanceName)].Settings.DataDiskSizeGb
		}
		op("UPDATE")
	case what == "users" && r.Method == http.MethodGet:
		writeJSONStatus(w, 200, &sqladmin.UsersListResponse{Items: m.sqlUsers[key]})
	case what == "users" && (r.Method == http.MethodPost || r.Method == http.MethodPut):
		u := &sqladmin.User{}
		_ = json.Unmarshal(body, u)
		if r.Method == http.MethodPut {
			u.Name, u.Host = r.URL.Query().Get("name"), r.URL.Query().Get("host")
		}
		// Either one creates the user or gives it the password.
		if i := slices.IndexFunc(m.sqlUsers[key], func(o *sqladmin.User) bool { return o.Name == u.Name && o.Host == u.Host }); i >= 0 {
			m.sqlUsers[key][i].Password = u.Password
		} else {
			m.sqlUsers[key] = append(m.sqlUsers[key], u)
		}
		op(map[string]string{http.MethodPost: "CREATE_USER", http.MethodPut: "UPDATE_USER"}[r.Method])
	case what == "databases" && r.Method == http.MethodGet && len(rest) == 3:
		writeJSONStatus(w, 200, &sqladmin.DatabasesListResponse{Items: m.sqlDatabases[key]})
	case what == "databases" && r.Method == http.MethodPost && len(rest) == 3:
		db := &sqladmin.Database{}
		_ = json.Unmarshal(body, db)
		m.sqlDatabases[key] = append(m.sqlDatabases[key], db)
		op("CREATE_DATABASE")
	case what == "databases" && r.Method == http.MethodDelete && len(rest) == 4:
		m.sqlDatabases[key] = slices.DeleteFunc(m.sqlDatabases[key], func(d *sqladmin.Database) bool { return d.Name == rest[3] })
		op("DELETE_DATABASE")
	default:
		return false
	}
	return true
}

// createSQL creates the instance of the request, with the addresses it asks
// for, unless a failure is planned.
func (m *managedFake) createSQL(w http.ResponseWriter, r *http.Request, project string) {
	in := &sqladmin.DatabaseInstance{}
	_ = json.NewDecoder(r.Body).Decode(in)
	if m.sqlInstances[project+"/"+in.Name] != nil {
		apiError(w, fakeErr{409, "instanceAlreadyExists", "The Cloud SQL instance already exists."})
		return
	}
	in.Project, in.State, in.InstanceType, in.GceZone = project, sqlRunnable, "CLOUD_SQL_INSTANCE", in.Region+"-a"
	if in.Settings.IpConfiguration.PrivateNetwork != "" {
		in.IpAddresses = append(in.IpAddresses, &sqladmin.IpMapping{Type: sqlPrivateIP, IpAddress: "10.0.0.7"})
	}
	if in.Settings.IpConfiguration.Ipv4Enabled {
		in.IpAddresses = append(in.IpAddresses, &sqladmin.IpMapping{Type: sqlPrimaryIP, IpAddress: "203.0.113.30"})
	}
	failed := m.opError != ""
	op := m.newOp(project)
	if op.OperationType = "CREATE"; !failed {
		m.sqlInstances[project+"/"+in.Name] = in
	}
	writeJSONStatus(w, 200, op)
}

// leaveBackups does to the backups of an instance what its deletion does:
// they go, or stay as those of a deleted instance, and a final one is taken.
func (m *managedFake) leaveBackups(project string, in *sqladmin.DatabaseInstance) {
	const at = "2026-01-05T00:00:00Z"
	settings := in.Settings
	if settings == nil {
		settings = &sqladmin.Settings{}
	}
	keep := []*sqladmin.Backup{}
	for _, b := range m.sqlBackups[project] {
		if b.Instance == in.Name && b.InstanceDeletionTime == "" {
			if !settings.RetainBackupsOnDelete {
				continue
			}
			b.InstanceDeletionTime, b.InstanceSettings = at, in
			for _, run := range m.sqlRuns[project+"/"+in.Name] {
				if itoa(run.Id) == lastSegment(b.BackupRun) {
					b.BackupInterval = &sqladmin.Interval{StartTime: run.StartTime, EndTime: run.EndTime}
				}
			}
		}
		keep = append(keep, b)
	}
	if f := settings.FinalBackupConfig; f != nil && f.Enabled {
		keep = append(keep, &sqladmin.Backup{Name: "projects/" + project + "/backups/final-1", Instance: in.Name, Type: "FINAL", State: sqlBackupSuccessful,
			BackupInterval: &sqladmin.Interval{StartTime: at, EndTime: at}, ExpiryTime: "2026-02-04T00:00:00Z", InstanceDeletionTime: at, InstanceSettings: in})
	}
	m.sqlBackups[project] = keep
	delete(m.sqlRuns, project+"/"+in.Name)
}

// addSQLOp records an operation of an instance of the harness as it is.
func (f *fakeCompute) addSQLOp(instance string, op *sqladmin.Operation) {
	m := f.state()
	m.nextID++
	op.Name, op.TargetId, op.User = "op-"+itoa(m.nextID), instance, "alice@example.com"
	m.ops["proj/"+op.Name] = op
	m.sqlOps = append(m.sqlOps, op)
}

// listOps are the operations of an instance, newest first, a page at a
// time.
func (m *managedFake) listOps(project string, q url.Values) *sqladmin.OperationsListResponse {
	var of []*sqladmin.Operation
	for _, op := range slices.Backward(m.sqlOps) {
		if op.TargetId == q.Get("instance") {
			of = append(of, op)
		}
	}
	from, _ := strconv.Atoi(q.Get("pageToken"))
	n, _ := strconv.Atoi(q.Get("maxResults"))
	// A page can be smaller than asked for.
	to := min(from+min(n, 2), len(of))
	res := &sqladmin.OperationsListResponse{Items: of[from:to]}
	if to < len(of) {
		res.NextPageToken = strconv.Itoa(to)
	}
	return res
}

// sqlFlagLists are some flags of some versions, as the Cloud SQL Admin API
// lists them.
var sqlFlagLists = map[string][]*sqladmin.Flag{
	"MYSQL_8_4": {
		{Name: "max_connections", Type: sqlFlagInt, MinValue: 1, MaxValue: 100000},
		{Name: "wait_timeout", Type: sqlFlagInt, MinValue: 1, MaxValue: 31536000},
		{Name: "interactive_timeout", Type: sqlFlagInt, MinValue: 1, MaxValue: 31536000},
		{Name: "innodb_buffer_pool_size", Type: sqlFlagInt, MinValue: 5242880, MaxValue: math.MaxInt64},
		{Name: "tmp_table_size", Type: sqlFlagInt, MinValue: 1024, MaxValue: 67108864},
		{Name: "bulk_insert_buffer_size", Type: sqlFlagInt, MaxValue: 4294967295},
		{Name: "thread_stack", Type: sqlFlagInt, MinValue: 131072, MaxValue: math.MaxInt64, RequiresRestart: true},
		{Name: "query_prealloc_size", Type: sqlFlagInt, MinValue: 8192, MaxValue: math.MaxInt64},
		{Name: "max_allowed_packet", Type: sqlFlagInt, MinValue: 16384, MaxValue: 1073741824},
		{Name: "general_log", Type: sqlFlagBool},
		{Name: "skip_show_database", Type: sqlFlagBool, RequiresRestart: true},
		{Name: "long_query_time", Type: sqlFlagFloat},
		{Name: "log_output", Type: "STRING", AllowedStringValues: []string{"FILE", "TABLE", "NONE"}},
		{Name: "optimizer_switch", Type: "STRING"},
		{Name: "character_set_server", Type: "STRING", AllowedStringValues: []string{"big5", "dec8", "cp850", "hp8", "koi8r", "latin1", "latin2", "swe7", "ascii", "ujis", "sjis", "hebrew", "utf8mb4"}},
		{Name: "character_set_server_x", Type: "STRING", AllowedStringValues: []string{"big5", "dec8", "cp850", "hp8", "koi8r", "latin1", "latin2", "swe7", "ascii", "ujis", "sjis", "hebrew", "utf8mb4"}},
		{Name: "sql_mode", Type: sqlFlagList, AllowedStringValues: []string{"ANSI_QUOTES", "STRICT_ALL_TABLES", "TRADITIONAL"}},
		{Name: "default_time_zone", Type: sqlFlagZone, RequiresRestart: true},
		{Name: "bare", Type: sqlFlagNone},
	},
	"MYSQL_8_0": {
		{Name: "tls_version", Type: "STRING", AllowedStringValues: []string{"TLSv1.2"}},
		{Name: "tls_version", Type: "STRING", AllowedStringValues: []string{"TLSv1.2", "TLSv1.3"}},
	},
	"MYSQL_8_0_41": {{Name: "tls_version", Type: "STRING", AllowedStringValues: []string{"TLSv1.3"}}},
	"POSTGRES_17": {
		{Name: "max_connections", Type: sqlFlagInt, MinValue: 14, MaxValue: 262143, RequiresRestart: true},
		{Name: "max_parallel_workers", Type: sqlFlagInt, MaxValue: 96},
		{Name: "shared_buffers", Type: sqlFlagInt, MinValue: 16, MaxValue: 1073741823, RequiresRestart: true},
		{Name: "effective_cache_size", Type: sqlFlagInt, MinValue: 1, MaxValue: 2147483647},
		{Name: "work_mem", Type: sqlFlagInt, MinValue: 64, MaxValue: 2147483647},
		{Name: "autovacuum_work_mem", Type: sqlFlagInt, MinValue: -1, MaxValue: 2147483647},
		{Name: "logical_decoding_work_mem", Type: sqlFlagInt, MinValue: 64, MaxValue: 2147483647},
		{Name: "temp_buffers", Type: sqlFlagInt, MinValue: 100, MaxValue: 1073741823},
		{Name: "wal_buffers", Type: sqlFlagInt, MinValue: -1, MaxValue: 262143, RequiresRestart: true},
		{Name: "wal_decode_buffer_size", Type: sqlFlagInt, MinValue: 65536, MaxValue: 1073741823},
		{Name: "bgwriter_delay", Type: sqlFlagInt, MinValue: 10, MaxValue: 10000},
		{Name: "idle_in_transaction_session_timeout", Type: sqlFlagInt, MaxValue: 2147483647},
		{Name: "log_min_duration_statement", Type: sqlFlagInt, MinValue: -1, MaxValue: 2147483647},
		{Name: "log_statement", Type: "STRING"},
		{Name: "anon.salt", Type: "STRING"},
		{Name: "default_transaction_isolation", Type: "STRING", AllowedStringValues: []string{"serializable", "'repeatable read'", "'read committed'"}},
		{Name: "bare", Type: sqlFlagNone},
	},
	"SQLSERVER_2022_WEB": {
		{Name: "user connections", Type: sqlFlagInt, MinValue: 10, MaxValue: 32767, AllowedIntValues: []int64{0}, RequiresRestart: true},
		{Name: "max server memory (mb)", Type: sqlFlagInt, MinValue: 1000, MaxValue: 2147483647},
		{Name: "1204", Type: sqlFlagBool},
	},
}

// sqlTierList are the tiers of a fixed size Cloud SQL lists: those polyctl
// knows by their names, and one it does not. The custom ones are not
// listed.
func sqlTierList() (out []*sqladmin.Tier) {
	ids := append(slices.Clone(sqlSharedCoreTiers), "db-n1-standard-1", "db-n1-standard-2", "db-n1-highmem-2", "db-new-4")
	for _, f := range sqlFamilies {
		ids = append(ids, f.tiers()...)
	}
	for _, id := range ids {
		out = append(out, &sqladmin.Tier{Tier: id})
	}
	return out
}

// handleSQLFlags serves the flags of a version; one Cloud SQL does not know
// by that name is 400.
func (f *fakeCompute) handleSQLFlags(w http.ResponseWriter, r *http.Request) {
	m := f.state()
	m.quota = append(m.quota, r.Header.Get(quotaProjectHeader))
	v := r.URL.Query().Get("databaseVersion")
	m.flagVersions = append(m.flagVersions, v)
	switch list, ok := sqlFlagLists[v]; {
	case m.noFlags:
		apiError(w, fakeErr{500, "internalError", "An internal error occurred."})
	case !ok:
		apiError(w, fakeErr{400, "invalid", "Invalid value for databaseVersion."})
	default:
		writeJSONStatus(w, 200, &sqladmin.FlagsListResponse{Items: list})
	}
}
