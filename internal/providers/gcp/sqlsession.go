package gcp

import (
	"slices"
	"strings"
)

// sqlSessionFlags are the flags of MySQL that a connection has a value of
// its own of, which it takes over when it is opened: a change does not
// reach the open ones. They are the flags of Cloud SQL whose variable the
// MySQL Reference Manual gives the scope "Global, Session" or "Session"
// (8.0 to 9.7, read in December 2026), and the two of the query cache of
// 5.7, by its source; default_time_zone is the time_zone of a connection.
// In the order of their names.
var sqlSessionFlags = []string{
	"auto_increment_increment", "auto_increment_offset", "autocommit", "binlog_row_image", "binlog_row_value_options",
	"binlog_rows_query_log_events", "binlog_transaction_compression", "binlog_transaction_compression_level_zstd",
	"block_encryption_mode", "bulk_insert_buffer_size", "character_set_server", "collation_server", "completion_type",
	"connection_memory_chunk_size", "connection_memory_limit", "cte_max_recursion_depth", "default_time_zone",
	"default_tmp_storage_engine", "default_week_format", "div_precision_increment", "end_markers_in_json",
	"eq_range_index_dive_limit", "explicit_defaults_for_timestamp", "generated_random_password_length",
	"global_connection_memory_tracking", "group_concat_max_len", "histogram_generation_max_mem_size",
	"information_schema_stats_expiry", "innodb_ddl_buffer_size", "innodb_ddl_threads", "innodb_ft_enable_stopword",
	"innodb_ft_user_stopword_table", "innodb_lock_wait_timeout", "innodb_parallel_read_threads", "innodb_strict_mode",
	"innodb_table_locks", "interactive_timeout", "internal_tmp_mem_storage_engine", "join_buffer_size",
	"keep_files_on_create", "lc_time_names", "lock_wait_timeout", "long_query_time", "max_allowed_packet",
	"max_error_count", "max_execution_time", "max_heap_table_size", "max_join_size", "max_length_for_sort_data",
	"max_points_in_geometry", "max_seeks_for_key", "max_sort_length", "max_sp_recursion_depth", "max_user_connections",
	"min_examined_row_limit", "myisam_sort_buffer_size", "myisam_stats_method", "net_buffer_length", "net_read_timeout",
	"net_retry_count", "net_write_timeout", "optimizer_prune_level", "optimizer_search_depth", "optimizer_switch",
	"optimizer_trace", "optimizer_trace_features", "optimizer_trace_limit", "optimizer_trace_max_mem_size",
	"optimizer_trace_offset", "parser_max_mem_size", "preload_buffer_size", "query_alloc_block_size",
	"query_cache_type", "query_cache_wlock_invalidate", "query_prealloc_size", "range_alloc_block_size",
	"range_optimizer_max_mem_size", "read_buffer_size", "read_rnd_buffer_size", "restrict_fk_on_non_standard_key",
	"session_track_gtids", "session_track_schema", "session_track_state_change", "session_track_system_variables",
	"session_track_transaction_info", "show_create_table_verbosity", "sort_buffer_size",
	"sql_generate_invisible_primary_key", "sql_mode", "sql_require_primary_key", "tmp_table_size",
	"transaction_alloc_block_size", "transaction_isolation", "transaction_prealloc_size",
	"transaction_write_set_extraction", "updatable_views_with_limit", "wait_timeout", "windowing_use_high_precision",
}

// sqlSetFlags are the flags of MySQL whose value is a set: its members with
// commas between them, in whatever order, which the server keeps as one
// number. They are the flags of Cloud SQL whose variable the MySQL
// Reference Manual gives the type "Set" (8.0 to 9.7, read in December
// 2026). In the order of their names.
var sqlSetFlags = []string{"binlog_row_value_options", "log_output", "optimizer_switch", "replica_type_conversions", "slave_type_conversions", "sql_mode"}

// sqlSameSet reports whether two values of such a flag have the same
// members, each as often, in whatever order.
func sqlSameSet(a, b string) bool {
	x, y := strings.Split(a, ","), strings.Split(b, ",")
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}
