// packet-globex-mdp3.c
/* packet-globex-mdp3.c
 * Routines for Cme Mdp3 dissection
 *
 * Aggregated protocol versions: 1.13, 1.12, 1.11, 1.10, 1.9, 1.8, 1.6, 1.5
 * Version selection: automatic by send time, or forced by preference
 *
 * Generated from the Omi binary model library
 *
 * Models:
 *   Cme.Globex.Mdp3.Sbe.v1.13
 *   Cme.Globex.Mdp3.Sbe.v1.12
 *   Cme.Globex.Mdp3.Sbe.v1.11
 *   Cme.Globex.Mdp3.Sbe.v1.10
 *   Cme.Globex.Mdp3.Sbe.v1.9
 *   Cme.Globex.Mdp3.Sbe.v1.8
 *   Cme.Globex.Mdp3.Sbe.v1.6
 *   Cme.Globex.Mdp3.Sbe.v1.5
 *
 * Authors: Omi Developers
 *
 * The Open Markets Initiative
 *   https://openmarketsinitiative.com
 *
 * Copyright (c) 2026 Scaled Sources LLC.
 *   https://www.scaledsources.com
 *
 * This dissector code is contributed by The Open Markets Initiative under
 * the license noted below.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <wireshark.h>

#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/prefs.h>
#include <epan/conversation.h>
#include <wsutil/array.h>

void proto_register_globex_mdp3(void);
void proto_reg_handoff_globex_mdp3(void);

static dissector_handle_t globex_mdp3_handle;

static int proto_globex_mdp3;

/*
 * Globex Mdp3 Header
 */

#define GLOBEX_MDP3_UDP_PACKET_HEADER_SIZE 12 /* Binary Packet Header */
#define GLOBEX_MDP3_CLIENT_TCP_PACKET_HEADER_SIZE 235 /* Client Tcp Frame */
#define GLOBEX_MDP3_SERVER_TCP_PACKET_HEADER_SIZE 3840 /* Server Tcp Frame */

/*
 * Globex Mdp3 Field Handles
 */

static int hf_globex_mdp3_access_key_id;
static int hf_globex_mdp3_actual;
static int hf_globex_mdp3_aggressor_indicator;
static int hf_globex_mdp3_aggressor_side;
static int hf_globex_mdp3_alt_min_price_increment;
static int hf_globex_mdp3_alt_min_quote_life;
static int hf_globex_mdp3_alt_price_increment_constraint;
static int hf_globex_mdp3_appl_id;
static int hf_globex_mdp3_asset;
static int hf_globex_mdp3_block_length;
static int hf_globex_mdp3_block_trade_eligible;
static int hf_globex_mdp3_broken_date_end;
static int hf_globex_mdp3_broken_date_guid;
static int hf_globex_mdp3_broken_date_security_id;
static int hf_globex_mdp3_broken_date_start;
static int hf_globex_mdp3_broken_date_term_type;
static int hf_globex_mdp3_cfi_code;
static int hf_globex_mdp3_cleared_volume;
static int hf_globex_mdp3_collateral_market_price;
static int hf_globex_mdp3_contract_multiplier;
static int hf_globex_mdp3_contract_multiplier_unit;
static int hf_globex_mdp3_country_of_issue;
static int hf_globex_mdp3_coupon_day_count;
static int hf_globex_mdp3_coupon_frequency_period;
static int hf_globex_mdp3_coupon_frequency_unit;
static int hf_globex_mdp3_coupon_rate;
static int hf_globex_mdp3_currency;
static int hf_globex_mdp3_current_chunk;
static int hf_globex_mdp3_daily_product_eligibility;
static int hf_globex_mdp3_dated_date;
static int hf_globex_mdp3_day;
static int hf_globex_mdp3_decay_quantity;
static int hf_globex_mdp3_decay_start_date;
static int hf_globex_mdp3_decaying_product_eligibility;
static int hf_globex_mdp3_dirty_price;
static int hf_globex_mdp3_display_factor;
static int hf_globex_mdp3_display_factor_v19;
static int hf_globex_mdp3_display_factor_ex;
static int hf_globex_mdp3_ebf_eligible;
static int hf_globex_mdp3_efix_instrument;
static int hf_globex_mdp3_efp_eligible;
static int hf_globex_mdp3_efr_eligible;
static int hf_globex_mdp3_efs_eligible;
static int hf_globex_mdp3_electronic_match_eligible;
static int hf_globex_mdp3_encoding_type;
static int hf_globex_mdp3_end_date;
static int hf_globex_mdp3_end_of_event;
static int hf_globex_mdp3_error_codes;
static int hf_globex_mdp3_event_time;
static int hf_globex_mdp3_event_type;
static int hf_globex_mdp3_final;
static int hf_globex_mdp3_final_daily;
static int hf_globex_mdp3_financial_instrument_full_name;
static int hf_globex_mdp3_firm;
static int hf_globex_mdp3_fix_rate_local_time;
static int hf_globex_mdp3_fix_rate_local_time_zone;
static int hf_globex_mdp3_flow_schedule_type;
static int hf_globex_mdp3_fx_benchmark_rate_fix;
static int hf_globex_mdp3_fx_currency_symbol;
static int hf_globex_mdp3_fx_min_lot_size;
static int hf_globex_mdp3_gt_orders_eligibility;
static int hf_globex_mdp3_halt_reason;
static int hf_globex_mdp3_heart_bt_int;
static int hf_globex_mdp3_hedge_instrument;
static int hf_globex_mdp3_high_limit_price;
static int hf_globex_mdp3_high_limit_price_v19;
static int hf_globex_mdp3_high_limit_price_ex;
static int hf_globex_mdp3_hmac_signature;
static int hf_globex_mdp3_ilink_indicative_mass_quoting_eligible;
static int hf_globex_mdp3_implied_matching_eligibility;
static int hf_globex_mdp3_inst_attrib_value;
static int hf_globex_mdp3_inst_attrib_value_v111;
static int hf_globex_mdp3_inst_attrib_value_v19;
static int hf_globex_mdp3_inst_attrib_value_v18;
static int hf_globex_mdp3_instrument_guid;
static int hf_globex_mdp3_intervening_days;
static int hf_globex_mdp3_intraday;
static int hf_globex_mdp3_inverted_book;
static int hf_globex_mdp3_is_aon_instrument;
static int hf_globex_mdp3_is_fractional;
static int hf_globex_mdp3_issue_date;
static int hf_globex_mdp3_issuer;
static int hf_globex_mdp3_last_implied_msg;
static int hf_globex_mdp3_last_msg_seq_num_processed;
static int hf_globex_mdp3_last_qty;
static int hf_globex_mdp3_last_quote_msg;
static int hf_globex_mdp3_last_stats_msg;
static int hf_globex_mdp3_last_trade_msg;
static int hf_globex_mdp3_last_update_time;
static int hf_globex_mdp3_last_volume_msg;
static int hf_globex_mdp3_leg_option_delta;
static int hf_globex_mdp3_leg_price;
static int hf_globex_mdp3_leg_price_v19;
static int hf_globex_mdp3_leg_price_ex;
static int hf_globex_mdp3_leg_ratio_qty;
static int hf_globex_mdp3_leg_security_id;
static int hf_globex_mdp3_leg_side;
static int hf_globex_mdp3_logout_text;
static int hf_globex_mdp3_lot_type;
static int hf_globex_mdp3_low_limit_price;
static int hf_globex_mdp3_low_limit_price_v19;
static int hf_globex_mdp3_low_limit_price_ex;
static int hf_globex_mdp3_main_fraction;
static int hf_globex_mdp3_market_depth;
static int hf_globex_mdp3_market_segment_id;
static int hf_globex_mdp3_market_set;
static int hf_globex_mdp3_match_algorithm;
static int hf_globex_mdp3_match_event_indicator;
static int hf_globex_mdp3_maturity_date;
static int hf_globex_mdp3_max_bid_ask_constraint;
static int hf_globex_mdp3_max_no_of_substitutions;
static int hf_globex_mdp3_max_price_discretion_offset;
static int hf_globex_mdp3_max_price_variation;
static int hf_globex_mdp3_max_price_variation_v19;
static int hf_globex_mdp3_max_price_variation_ex;
static int hf_globex_mdp3_max_trade_vol;
static int hf_globex_mdp3_md_display_qty;
static int hf_globex_mdp3_md_display_qty_optional;
static int hf_globex_mdp3_md_entry_px;
static int hf_globex_mdp3_md_entry_px_ex;
static int hf_globex_mdp3_md_entry_px_optional;
static int hf_globex_mdp3_md_entry_px_optional_ex;
static int hf_globex_mdp3_md_entry_size;
static int hf_globex_mdp3_md_entry_size_v18;
static int hf_globex_mdp3_md_entry_size_optional;
static int hf_globex_mdp3_md_entry_size_optional_v18;
static int hf_globex_mdp3_md_entry_size_short;
static int hf_globex_mdp3_md_entry_size_short_optional;
static int hf_globex_mdp3_md_entry_type;
static int hf_globex_mdp3_md_entry_type_book;
static int hf_globex_mdp3_md_entry_type_daily_statistics;
static int hf_globex_mdp3_md_entry_type_statistics;
static int hf_globex_mdp3_md_feed_type;
static int hf_globex_mdp3_md_order_priority;
static int hf_globex_mdp3_md_order_priority_v19;
static int hf_globex_mdp3_md_order_priority_optional;
static int hf_globex_mdp3_md_price_level;
static int hf_globex_mdp3_md_price_level_optional;
static int hf_globex_mdp3_md_price_level_unsigned_optional;
static int hf_globex_mdp3_md_req_id;
static int hf_globex_mdp3_md_req_id_optional;
static int hf_globex_mdp3_md_req_id_status;
static int hf_globex_mdp3_md_req_rej_reason;
static int hf_globex_mdp3_md_security_trading_status;
static int hf_globex_mdp3_md_stream_id;
static int hf_globex_mdp3_md_trade_entry;
static int hf_globex_mdp3_md_trade_entry_id;
static int hf_globex_mdp3_md_trade_entry_optional;
static int hf_globex_mdp3_md_update_action;
static int hf_globex_mdp3_message_sequence_number;
static int hf_globex_mdp3_message_size;
static int hf_globex_mdp3_min_cab_price;
static int hf_globex_mdp3_min_cab_price_v19;
static int hf_globex_mdp3_min_cab_price_ex;
static int hf_globex_mdp3_min_lot_size;
static int hf_globex_mdp3_min_price_increment;
static int hf_globex_mdp3_min_price_increment_amount;
static int hf_globex_mdp3_min_price_increment_amount_v19;
static int hf_globex_mdp3_min_price_increment_amount_ex;
static int hf_globex_mdp3_min_price_increment_ex;
static int hf_globex_mdp3_min_price_increment_optional;
static int hf_globex_mdp3_min_price_increment_optional_ex;
static int hf_globex_mdp3_min_quote_life;
static int hf_globex_mdp3_min_trade_vol;
static int hf_globex_mdp3_money_or_par;
static int hf_globex_mdp3_month;
static int hf_globex_mdp3_mtf_regulated;
static int hf_globex_mdp3_negative_price_outright_eligible;
static int hf_globex_mdp3_negative_strike_eligible;
static int hf_globex_mdp3_no_chunks;
static int hf_globex_mdp3_null_value;
static int hf_globex_mdp3_num_in_group;
static int hf_globex_mdp3_number_of_orders;
static int hf_globex_mdp3_number_of_orders_v18;
static int hf_globex_mdp3_number_of_orders_optional;
static int hf_globex_mdp3_open_close_settl_flag;
static int hf_globex_mdp3_open_interest_qty;
static int hf_globex_mdp3_order_cross_eligible;
static int hf_globex_mdp3_order_id;
static int hf_globex_mdp3_order_id_optional;
static int hf_globex_mdp3_order_qty;
static int hf_globex_mdp3_order_update_action;
static int hf_globex_mdp3_original_contract_size;
static int hf_globex_mdp3_otc_eligible;
static int hf_globex_mdp3_packet_sequence_number;
static int hf_globex_mdp3_padding_1;
static int hf_globex_mdp3_padding_2;
static int hf_globex_mdp3_padding_3;
static int hf_globex_mdp3_padding_4;
static int hf_globex_mdp3_padding_5;
static int hf_globex_mdp3_padding_6;
static int hf_globex_mdp3_padding_7;
static int hf_globex_mdp3_par_value;
static int hf_globex_mdp3_party_role_clearing_org;
static int hf_globex_mdp3_price_display_format;
static int hf_globex_mdp3_price_precision;
static int hf_globex_mdp3_price_quote_currency;
static int hf_globex_mdp3_price_quote_method;
static int hf_globex_mdp3_price_ratio;
static int hf_globex_mdp3_price_ratio_v19;
static int hf_globex_mdp3_price_ratio_ex;
static int hf_globex_mdp3_put_or_call;
static int hf_globex_mdp3_quote_req_id;
static int hf_globex_mdp3_quote_type;
static int hf_globex_mdp3_rate_source;
static int hf_globex_mdp3_reason;
static int hf_globex_mdp3_recovery_msg;
static int hf_globex_mdp3_reference_id;
static int hf_globex_mdp3_related_instrument_guid;
static int hf_globex_mdp3_related_security_id;
static int hf_globex_mdp3_related_symbol;
static int hf_globex_mdp3_repo_sub_type;
static int hf_globex_mdp3_request_timestamp;
static int hf_globex_mdp3_reserved_21_to_32;
static int hf_globex_mdp3_reserved_23_to_32;
static int hf_globex_mdp3_reserved_25_to_32;
static int hf_globex_mdp3_reserved_29_to_32;
static int hf_globex_mdp3_reserved_5_to_7;
static int hf_globex_mdp3_reserved_7;
static int hf_globex_mdp3_rfq_cross_eligible;
static int hf_globex_mdp3_risk_set;
static int hf_globex_mdp3_rounded;
static int hf_globex_mdp3_rpt_seq;
static int hf_globex_mdp3_schema_id;
static int hf_globex_mdp3_secret_key_secure_id_expiration;
static int hf_globex_mdp3_security_alt_id;
static int hf_globex_mdp3_security_alt_id_source;
static int hf_globex_mdp3_security_exchange;
static int hf_globex_mdp3_security_group;
static int hf_globex_mdp3_security_id;
static int hf_globex_mdp3_security_id_optional;
static int hf_globex_mdp3_security_sub_type;
static int hf_globex_mdp3_security_trading_event;
static int hf_globex_mdp3_security_trading_status;
static int hf_globex_mdp3_security_type;
static int hf_globex_mdp3_security_update_action;
static int hf_globex_mdp3_sef_regulated;
static int hf_globex_mdp3_sending_time;
static int hf_globex_mdp3_session;
static int hf_globex_mdp3_session_text;
static int hf_globex_mdp3_settl_currency;
static int hf_globex_mdp3_settl_date;
static int hf_globex_mdp3_settl_price_type;
static int hf_globex_mdp3_settl_price_type_v18;
static int hf_globex_mdp3_settl_type;
static int hf_globex_mdp3_settlement_locale;
static int hf_globex_mdp3_side;
static int hf_globex_mdp3_side_v19;
static int hf_globex_mdp3_side_optional;
static int hf_globex_mdp3_start_date;
static int hf_globex_mdp3_strike_currency;
static int hf_globex_mdp3_strike_price;
static int hf_globex_mdp3_strike_price_v19;
static int hf_globex_mdp3_strike_price_ex;
static int hf_globex_mdp3_sub_fraction;
static int hf_globex_mdp3_subscription_req_type;
static int hf_globex_mdp3_symbol;
static int hf_globex_mdp3_tcp_sending_time;
static int hf_globex_mdp3_template_id;
static int hf_globex_mdp3_term_code;
static int hf_globex_mdp3_termination_type;
static int hf_globex_mdp3_text;
static int hf_globex_mdp3_tick_rule;
static int hf_globex_mdp3_tot_num_reports;
static int hf_globex_mdp3_tot_num_reports_optional;
static int hf_globex_mdp3_trade_date;
static int hf_globex_mdp3_trade_id;
static int hf_globex_mdp3_trade_link_id;
static int hf_globex_mdp3_tradeable_size;
static int hf_globex_mdp3_trading_reference_date;
static int hf_globex_mdp3_trading_reference_price;
static int hf_globex_mdp3_trading_reference_price_v19;
static int hf_globex_mdp3_trading_reference_price_ex;
static int hf_globex_mdp3_transact_time;
static int hf_globex_mdp3_triangulation_eligible;
static int hf_globex_mdp3_underlying_country_of_issue;
static int hf_globex_mdp3_underlying_financial_instrument_full_name;
static int hf_globex_mdp3_underlying_instrument_guid;
static int hf_globex_mdp3_underlying_instrument_guid_optional;
static int hf_globex_mdp3_underlying_issuer;
static int hf_globex_mdp3_underlying_maturity_date;
static int hf_globex_mdp3_underlying_max_life_time;
static int hf_globex_mdp3_underlying_min_days_to_maturity;
static int hf_globex_mdp3_underlying_product;
static int hf_globex_mdp3_underlying_product_optional;
static int hf_globex_mdp3_underlying_security_alt_id;
static int hf_globex_mdp3_underlying_security_alt_id_source;
static int hf_globex_mdp3_underlying_security_id;
static int hf_globex_mdp3_underlying_security_id_optional;
static int hf_globex_mdp3_underlying_security_type;
static int hf_globex_mdp3_underlying_symbol;
static int hf_globex_mdp3_unit_of_measure;
static int hf_globex_mdp3_unit_of_measure_qty;
static int hf_globex_mdp3_unit_of_measure_qty_v19;
static int hf_globex_mdp3_unit_of_measure_qty_ex;
static int hf_globex_mdp3_user_defined_instrument;
static int hf_globex_mdp3_uuid;
static int hf_globex_mdp3_variable_cab_eligible;
static int hf_globex_mdp3_variable_product_eligibility;
static int hf_globex_mdp3_version;
static int hf_globex_mdp3_volatility_quoted_option;
static int hf_globex_mdp3_week;
static int hf_globex_mdp3_workup_trading_status;
static int hf_globex_mdp3_year;
static int hf_globex_mdp3_zero_price_outright_eligible;

/*
 * Globex Mdp3 Subtrees
 */

static int ett_globex_mdp3;
static int ett_globex_mdp3_header;
static int ett_globex_mdp3_message;
static int ett_globex_mdp3_match_event_indicator;
static int ett_globex_mdp3_settl_price_type;
static int ett_globex_mdp3_inst_attrib_value;
static int ett_globex_mdp3_inst_attrib_value_v111;
static int ett_globex_mdp3_inst_attrib_value_v19;
static int ett_globex_mdp3_settl_price_type_v18;
static int ett_globex_mdp3_inst_attrib_value_v18;
static int ett_globex_mdp3_message_header;
static int ett_globex_mdp3_simple_binary_header;
static int ett_globex_mdp3_channel_reset_groups;
static int ett_globex_mdp3_group_size;
static int ett_globex_mdp3_channel_reset_group;
static int ett_globex_mdp3_incremental_refresh_volume_groups;
static int ett_globex_mdp3_incremental_refresh_volume_group;
static int ett_globex_mdp3_related_sym_groups;
static int ett_globex_mdp3_related_sym_group;
static int ett_globex_mdp3_incremental_refresh_book_groups;
static int ett_globex_mdp3_incremental_refresh_book_group;
static int ett_globex_mdp3_incremental_refresh_book_order_id_groups;
static int ett_globex_mdp3_group_size_8_byte;
static int ett_globex_mdp3_incremental_refresh_book_order_id_group;
static int ett_globex_mdp3_incremental_refresh_order_book_groups;
static int ett_globex_mdp3_incremental_refresh_order_book_group;
static int ett_globex_mdp3_incremental_refresh_trade_summary_groups;
static int ett_globex_mdp3_incremental_refresh_trade_summary_group;
static int ett_globex_mdp3_incremental_refresh_trade_summary_order_id_groups;
static int ett_globex_mdp3_incremental_refresh_trade_summary_order_id_group;
static int ett_globex_mdp3_incremental_refresh_daily_statistics_groups;
static int ett_globex_mdp3_incremental_refresh_daily_statistics_group;
static int ett_globex_mdp3_incremental_refresh_limits_banding_groups;
static int ett_globex_mdp3_incremental_refresh_limits_banding_group;
static int ett_globex_mdp3_incremental_refresh_session_statistics_groups;
static int ett_globex_mdp3_incremental_refresh_session_statistics_group;
static int ett_globex_mdp3_snapshot_full_refresh_groups;
static int ett_globex_mdp3_snapshot_full_refresh_group;
static int ett_globex_mdp3_snapshot_full_refresh_order_book_groups;
static int ett_globex_mdp3_snapshot_full_refresh_order_book_group;
static int ett_globex_mdp3_maturity_month_year;
static int ett_globex_mdp3_events_groups;
static int ett_globex_mdp3_events_group;
static int ett_globex_mdp3_feed_types_groups;
static int ett_globex_mdp3_feed_types_group;
static int ett_globex_mdp3_inst_attrib_groups;
static int ett_globex_mdp3_inst_attrib_group;
static int ett_globex_mdp3_lot_type_rules_groups;
static int ett_globex_mdp3_lot_type_rules_group;
static int ett_globex_mdp3_option_underlyings_groups;
static int ett_globex_mdp3_option_underlyings_group;
static int ett_globex_mdp3_option_related_instruments_groups;
static int ett_globex_mdp3_option_related_instruments_group;
static int ett_globex_mdp3_legs_groups;
static int ett_globex_mdp3_legs_group;
static int ett_globex_mdp3_repo_underlyings_groups;
static int ett_globex_mdp3_repo_underlyings_group;
static int ett_globex_mdp3_repo_related_instruments_groups;
static int ett_globex_mdp3_repo_related_instruments_group;
static int ett_globex_mdp3_broken_dates_groups;
static int ett_globex_mdp3_broken_dates_group;
static int ett_globex_mdp3_snapshot_refresh_top_orders_groups;
static int ett_globex_mdp3_snapshot_refresh_top_orders_group;
static int ett_globex_mdp3_security_status_workup_groups;
static int ett_globex_mdp3_security_status_workup_group;
static int ett_globex_mdp3_snapshot_full_refresh_tcp_groups;
static int ett_globex_mdp3_snapshot_full_refresh_tcp_group;
static int ett_globex_mdp3_collateral_market_value_groups;
static int ett_globex_mdp3_collateral_market_value_group;
static int ett_globex_mdp3_fx_lot_type_rules_groups;
static int ett_globex_mdp3_fx_lot_type_rules_group;
static int ett_globex_mdp3_trading_sessions_groups;
static int ett_globex_mdp3_trading_sessions_group;
static int ett_globex_mdp3_incremental_refresh_book_long_groups;
static int ett_globex_mdp3_incremental_refresh_book_long_group;
static int ett_globex_mdp3_incremental_refresh_book_long_order_id_groups;
static int ett_globex_mdp3_incremental_refresh_book_long_order_id_group;
static int ett_globex_mdp3_incremental_refresh_trade_summary_long_groups;
static int ett_globex_mdp3_incremental_refresh_trade_summary_long_group;
static int ett_globex_mdp3_incremental_refresh_trade_summary_long_order_id_groups;
static int ett_globex_mdp3_incremental_refresh_trade_summary_long_order_id_group;
static int ett_globex_mdp3_incremental_refresh_volume_long_groups;
static int ett_globex_mdp3_incremental_refresh_volume_long_group;
static int ett_globex_mdp3_incremental_refresh_session_statistics_long_groups;
static int ett_globex_mdp3_incremental_refresh_session_statistics_long_group;
static int ett_globex_mdp3_snapshotfull_refresh_tcp_long_groups;
static int ett_globex_mdp3_snapshotfull_refresh_tcp_long_group;
static int ett_globex_mdp3_snapshot_full_refresh_long_groups;
static int ett_globex_mdp3_snapshot_full_refresh_long_group;
static int ett_globex_mdp3_market_data_request_security_groups;
static int ett_globex_mdp3_market_data_request_security_group;
static int ett_globex_mdp3_market_data_request_related_symbol_groups;
static int ett_globex_mdp3_market_data_request_related_symbol_group;
static int ett_globex_mdp3_request_ack_security_groups;
static int ett_globex_mdp3_request_ack_security_group;
static int ett_globex_mdp3_request_ack_related_symbol_groups;
static int ett_globex_mdp3_request_ack_related_symbol_group;
static int ett_globex_mdp3_security_list_request_security_groups;
static int ett_globex_mdp3_security_list_request_security_group;
static int ett_globex_mdp3_security_list_request_related_symbol_groups;
static int ett_globex_mdp3_security_list_request_related_symbol_group;
static int ett_globex_mdp3_security_status_request_security_groups;
static int ett_globex_mdp3_security_status_request_security_group;
static int ett_globex_mdp3_security_status_request_related_symbol_groups;
static int ett_globex_mdp3_security_status_request_related_symbol_group;
static int ett_globex_mdp3_client_technical_header;
static int ett_globex_mdp3_server_technical_header;
static int ett_globex_mdp3_incremental_refresh_trade_summary_groups_v111;
static int ett_globex_mdp3_incremental_refresh_trade_summary_group_v111;
static int ett_globex_mdp3_inst_attrib_groups_v111;
static int ett_globex_mdp3_inst_attrib_group_v111;
static int ett_globex_mdp3_repo_underlyings_groups_v110;
static int ett_globex_mdp3_repo_underlyings_group_v110;
static int ett_globex_mdp3_inst_attrib_groups_v19;
static int ett_globex_mdp3_inst_attrib_group_v19;
static int ett_globex_mdp3_legacy_legs_groups;
static int ett_globex_mdp3_legacy_legs_group;
static int ett_globex_mdp3_incremental_refresh_book_legacy_groups;
static int ett_globex_mdp3_incremental_refresh_book_legacy_group;
static int ett_globex_mdp3_incremental_refresh_book_order_id_groups_v19;
static int ett_globex_mdp3_incremental_refresh_book_order_id_group_v19;
static int ett_globex_mdp3_incremental_refresh_daily_statistics_legacy_groups;
static int ett_globex_mdp3_incremental_refresh_daily_statistics_legacy_group;
static int ett_globex_mdp3_incremental_refresh_limits_banding_legacy_groups;
static int ett_globex_mdp3_incremental_refresh_limits_banding_legacy_group;
static int ett_globex_mdp3_incremental_refresh_session_statistics_legacy_groups;
static int ett_globex_mdp3_incremental_refresh_session_statistics_legacy_group;
static int ett_globex_mdp3_snapshot_full_refresh_legacy_groups;
static int ett_globex_mdp3_snapshot_full_refresh_legacy_group;
static int ett_globex_mdp3_related_sym_groups_v19;
static int ett_globex_mdp3_related_sym_group_v19;
static int ett_globex_mdp3_incremental_refresh_trade_summary_legacy_groups;
static int ett_globex_mdp3_incremental_refresh_trade_summary_legacy_group;
static int ett_globex_mdp3_incremental_refresh_order_book_legacy_groups;
static int ett_globex_mdp3_incremental_refresh_order_book_legacy_group;
static int ett_globex_mdp3_snapshot_full_refresh_order_book_legacy_groups;
static int ett_globex_mdp3_snapshot_full_refresh_order_book_legacy_group;
static int ett_globex_mdp3_incremental_refresh_book_groups_v19;
static int ett_globex_mdp3_incremental_refresh_book_group_v19;
static int ett_globex_mdp3_incremental_refresh_order_book_groups_v19;
static int ett_globex_mdp3_incremental_refresh_order_book_group_v19;
static int ett_globex_mdp3_incremental_refresh_limits_banding_groups_v19;
static int ett_globex_mdp3_incremental_refresh_limits_banding_group_v19;
static int ett_globex_mdp3_snapshot_full_refresh_order_book_groups_v19;
static int ett_globex_mdp3_snapshot_full_refresh_order_book_group_v19;
static int ett_globex_mdp3_legs_groups_v19;
static int ett_globex_mdp3_legs_group_v19;
static int ett_globex_mdp3_inst_attrib_groups_v18;
static int ett_globex_mdp3_inst_attrib_group_v18;
static int ett_globex_mdp3_incremental_refresh_book_groups_v18;
static int ett_globex_mdp3_incremental_refresh_book_group_v18;
static int ett_globex_mdp3_incremental_refresh_daily_statistics_groups_v18;
static int ett_globex_mdp3_incremental_refresh_daily_statistics_group_v18;
static int ett_globex_mdp3_incremental_refresh_limits_banding_groups_v18;
static int ett_globex_mdp3_incremental_refresh_limits_banding_group_v18;
static int ett_globex_mdp3_incremental_refresh_session_statistics_groups_v18;
static int ett_globex_mdp3_incremental_refresh_session_statistics_group_v18;
static int ett_globex_mdp3_incremental_refresh_trade_groups;
static int ett_globex_mdp3_incremental_refresh_trade_group;
static int ett_globex_mdp3_incremental_refresh_volume_groups_v18;
static int ett_globex_mdp3_incremental_refresh_volume_group_v18;
static int ett_globex_mdp3_snapshot_full_refresh_groups_v18;
static int ett_globex_mdp3_snapshot_full_refresh_group_v18;
static int ett_globex_mdp3_incremental_refresh_trade_summary_groups_v18;
static int ett_globex_mdp3_incremental_refresh_trade_summary_group_v18;
static int ett_globex_mdp3_incremental_refresh_order_book_groups_v18;
static int ett_globex_mdp3_incremental_refresh_order_book_group_v18;
static int ett_globex_mdp3_snapshot_full_refresh_order_book_groups_v18;
static int ett_globex_mdp3_snapshot_full_refresh_order_book_group_v18;
static int ett_globex_mdp3_incremental_refresh_session_statistics_groups_v16;
static int ett_globex_mdp3_incremental_refresh_session_statistics_group_v16;
static int ett_globex_mdp3_incremental_refresh_trade_summary_groups_v16;
static int ett_globex_mdp3_incremental_refresh_trade_summary_group_v16;

/*
 * Globex Mdp3 Expert Information
 */

static expert_field ei_globex_mdp3_length;

/*
 * Globex Mdp3 Preferences
 */


#define GLOBEX_MDP3_VERSION_AUTOMATIC 0
#define GLOBEX_MDP3_VERSION_1_13     1
#define GLOBEX_MDP3_VERSION_1_12     2
#define GLOBEX_MDP3_VERSION_1_11     3
#define GLOBEX_MDP3_VERSION_1_10     4
#define GLOBEX_MDP3_VERSION_1_9     5
#define GLOBEX_MDP3_VERSION_1_8     6
#define GLOBEX_MDP3_VERSION_1_6     7
#define GLOBEX_MDP3_VERSION_1_5     8

static const enum_val_t globex_mdp3_pref_version_vals[] = {
    { "automatic", "Automatic (by send time)", GLOBEX_MDP3_VERSION_AUTOMATIC },
    { "v1.13", "1.13", GLOBEX_MDP3_VERSION_1_13 },
    { "v1.12", "1.12", GLOBEX_MDP3_VERSION_1_12 },
    { "v1.11", "1.11", GLOBEX_MDP3_VERSION_1_11 },
    { "v1.10", "1.10", GLOBEX_MDP3_VERSION_1_10 },
    { "v1.9", "1.9", GLOBEX_MDP3_VERSION_1_9 },
    { "v1.8", "1.8", GLOBEX_MDP3_VERSION_1_8 },
    { "v1.6", "1.6", GLOBEX_MDP3_VERSION_1_6 },
    { "v1.5", "1.5", GLOBEX_MDP3_VERSION_1_5 },
    { NULL, NULL, 0 }
};

/* The version a frame was read with, for the protocol line */
static const char *
globex_mdp3_version_name(int version)
{
    switch (version) {
    case GLOBEX_MDP3_VERSION_1_13:
        return "1.13";
    case GLOBEX_MDP3_VERSION_1_12:
        return "1.12";
    case GLOBEX_MDP3_VERSION_1_11:
        return "1.11";
    case GLOBEX_MDP3_VERSION_1_10:
        return "1.10";
    case GLOBEX_MDP3_VERSION_1_9:
        return "1.9";
    case GLOBEX_MDP3_VERSION_1_8:
        return "1.8";
    case GLOBEX_MDP3_VERSION_1_6:
        return "1.6";
    case GLOBEX_MDP3_VERSION_1_5:
        return "1.5";
    }

    return "";
}

static int globex_mdp3_pref_version = GLOBEX_MDP3_VERSION_AUTOMATIC;

/* Version effective times, seconds since the unix epoch */
#define GLOBEX_MDP3_EFFECTIVE_1_13 UINT64_C(1681171200) /* 2023-04-11 */
#define GLOBEX_MDP3_EFFECTIVE_1_12 UINT64_C(1615334400) /* 2021-03-10 */
#define GLOBEX_MDP3_EFFECTIVE_1_11 UINT64_C(1583193600) /* 2020-03-03 */
#define GLOBEX_MDP3_EFFECTIVE_1_10 UINT64_C(1564099200) /* 2019-07-26 */
#define GLOBEX_MDP3_EFFECTIVE_1_9 UINT64_C(1520467200) /* 2018-03-08 */
#define GLOBEX_MDP3_EFFECTIVE_1_8 UINT64_C(1467331200) /* 2016-07-01 */
#define GLOBEX_MDP3_EFFECTIVE_1_6 UINT64_C(1452297600) /* 2016-01-09 */

/* Show preferences, one per message and struct */




static bool globex_mdp3_show_headers = true;
static bool globex_mdp3_show_schema_messages = true;
static bool globex_mdp3_show_application_messages = true;
static bool globex_mdp3_show_structs = true;

/* Show padding preference */

static bool globex_mdp3_show_padding = false;

/* Decimal places shown, the wire precision by default */

static unsigned globex_mdp3_pref_decimal_places = 9;

/* Connection roles, Client is the initiator, Server is the acceptor */
#define GLOBEX_MDP3_ROLE_RESOLVE 0
#define GLOBEX_MDP3_ROLE_INITIATOR 1
#define GLOBEX_MDP3_ROLE_ACCEPTOR 2


static int globex_mdp3_pref_assume_role = GLOBEX_MDP3_ROLE_RESOLVE;
static unsigned globex_mdp3_pref_acceptor_port = 0;
static bool globex_mdp3_pref_swap_sides = false;

static const enum_val_t globex_mdp3_assume_role_vals[] = {
    { "resolve", "Resolve from the conversation", GLOBEX_MDP3_ROLE_RESOLVE },
    { "initiator", "Initiator (Client)", GLOBEX_MDP3_ROLE_INITIATOR },
    { "acceptor", "Acceptor (Server)", GLOBEX_MDP3_ROLE_ACCEPTOR },
    { NULL, NULL, 0 }
};

/* Entries of a repeating group are numbered */

static bool globex_mdp3_pref_show_indexes = true;

/* Ports the feed arrives on, assigned per deployment */
#define GLOBEX_MDP3_PORTS_PREFERENCE_DEFAULT "14310,14314,14315,14340,14361,14382,15320,15340,15360"
#define GLOBEX_MDP3_PORTS_PREFERENCE_MAXIMUM 65535

static range_t *globex_mdp3_pref_ports;

/*
 * Globex Mdp3 Methods
 */

/* Select the protocol version, from the preference, the
   schema the frame declares, or the capture clock in seconds
   since the unix epoch */
static int
globex_mdp3_version(uint64_t seconds, int declared)
{
    if (globex_mdp3_pref_version != GLOBEX_MDP3_VERSION_AUTOMATIC) {
        return globex_mdp3_pref_version;
    }

    switch (declared) {
    case 13: return GLOBEX_MDP3_VERSION_1_13;
    case 12: return GLOBEX_MDP3_VERSION_1_12;
    case 11: return GLOBEX_MDP3_VERSION_1_11;
    case 10: return GLOBEX_MDP3_VERSION_1_10;
    case 9: return GLOBEX_MDP3_VERSION_1_9;
    case 8: return GLOBEX_MDP3_VERSION_1_8;
    case 6: return GLOBEX_MDP3_VERSION_1_6;
    case 5: return GLOBEX_MDP3_VERSION_1_5;
    }

    if (seconds >= GLOBEX_MDP3_EFFECTIVE_1_13) {
        return GLOBEX_MDP3_VERSION_1_13;
    }

    if (seconds >= GLOBEX_MDP3_EFFECTIVE_1_12) {
        return GLOBEX_MDP3_VERSION_1_12;
    }

    if (seconds >= GLOBEX_MDP3_EFFECTIVE_1_11) {
        return GLOBEX_MDP3_VERSION_1_11;
    }

    if (seconds >= GLOBEX_MDP3_EFFECTIVE_1_10) {
        return GLOBEX_MDP3_VERSION_1_10;
    }

    if (seconds >= GLOBEX_MDP3_EFFECTIVE_1_9) {
        return GLOBEX_MDP3_VERSION_1_9;
    }

    if (seconds >= GLOBEX_MDP3_EFFECTIVE_1_8) {
        return GLOBEX_MDP3_VERSION_1_8;
    }

    if (seconds >= GLOBEX_MDP3_EFFECTIVE_1_6) {
        return GLOBEX_MDP3_VERSION_1_6;
    }

    return GLOBEX_MDP3_VERSION_1_5;
}

/* What this protocol remembers across the frames of a conversation */
typedef struct globex_mdp3_conversation {
    address initiator;
    uint32_t port;
    bool swapped;
} globex_mdp3_conversation;

/* Record of the frame's conversation, created on its first frame */
static globex_mdp3_conversation *
globex_mdp3_conversation_of(packet_info *pinfo)
{
    conversation_t *conversation = find_or_create_conversation(pinfo);
    globex_mdp3_conversation *state = (globex_mdp3_conversation *)conversation_get_proto_data(conversation, proto_globex_mdp3);

    if (state == NULL) {
        state = wmem_new0(wmem_file_scope(), globex_mdp3_conversation);
        copy_address_wmem(wmem_file_scope(), &state->initiator, &pinfo->src);
        state->port = pinfo->srcport;
        conversation_add_proto_data(conversation, proto_globex_mdp3, state);
    }

    return state;
}

/* Round the fraction to the preferred decimal places, half away from zero */
static void
globex_mdp3_decimal_places(char *buf)
{
    char *point = strchr(buf, '.');

    if (point == NULL) {
        return;
    }

    unsigned places = globex_mdp3_pref_decimal_places;

    if (places >= strlen(point + 1)) {
        return;
    }

    /* The first digit dropped decides the rounding */
    bool up = point[1 + places] >= '5';
    char *end = point + 1 + places;

    if (places == 0) {
        end = point;
    }

    *end = '\0';

    if (!up) {
        return;
    }

    /* Carry from the last digit kept, over the point, the nines turning to zeros */
    char *digit = end - 1;

    while (digit >= buf && (*digit == '9' || *digit == '.')) {
        if (*digit == '9') {
            *digit = '0';
        }

        digit--;
    }

    if (digit >= buf && *digit >= '0' && *digit <= '8') {
        (*digit)++;
        return;
    }

    /* Every digit carried, so a one leads them, after the sign */
    char *lead = digit + 1;

    memmove(lead + 1, lead, strlen(lead) + 1);
    *lead = '1';
}

/* Format an implied 4 decimal place value */
static void
globex_mdp3_format_decimal_4_32_nullable(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 2147483647) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }
    int64_t units = value / 10000;
    int64_t fraction = value % 10000;

    if (fraction < 0) {
        fraction = -fraction;
    }

    if (value < 0 && units == 0) {
        snprintf(buf, ITEM_LABEL_LENGTH, "-0.%04" PRId64, fraction);
    }
    else {
        snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64 ".%04" PRId64, units, fraction);
    }

    globex_mdp3_decimal_places(buf);
}

/* Format an implied 7 decimal place value */
static void
globex_mdp3_format_decimal_7_64(char *buf, uint64_t raw)
{
    int64_t value = (int64_t)raw;
    int64_t units = value / 10000000;
    int64_t fraction = value % 10000000;

    if (fraction < 0) {
        fraction = -fraction;
    }

    if (value < 0 && units == 0) {
        snprintf(buf, ITEM_LABEL_LENGTH, "-0.%07" PRId64, fraction);
    }
    else {
        snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64 ".%07" PRId64, units, fraction);
    }

    globex_mdp3_decimal_places(buf);
}

/* Format an implied 7 decimal place value */
static void
globex_mdp3_format_decimal_7_64_nullable(char *buf, uint64_t raw)
{
    int64_t value = (int64_t)raw;

    if (value == 9223372036854775807) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }
    int64_t units = value / 10000000;
    int64_t fraction = value % 10000000;

    if (fraction < 0) {
        fraction = -fraction;
    }

    if (value < 0 && units == 0) {
        snprintf(buf, ITEM_LABEL_LENGTH, "-0.%07" PRId64, fraction);
    }
    else {
        snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64 ".%07" PRId64, units, fraction);
    }

    globex_mdp3_decimal_places(buf);
}

/* Format an implied 9 decimal place value */
static void
globex_mdp3_format_decimal_9_64(char *buf, uint64_t raw)
{
    int64_t value = (int64_t)raw;
    int64_t units = value / 1000000000;
    int64_t fraction = value % 1000000000;

    if (fraction < 0) {
        fraction = -fraction;
    }

    if (value < 0 && units == 0) {
        snprintf(buf, ITEM_LABEL_LENGTH, "-0.%09" PRId64, fraction);
    }
    else {
        snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64 ".%09" PRId64, units, fraction);
    }

    globex_mdp3_decimal_places(buf);
}

/* Format an implied 9 decimal place value */
static void
globex_mdp3_format_decimal_9_64_nullable(char *buf, uint64_t raw)
{
    int64_t value = (int64_t)raw;

    if (value == 9223372036854775807) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }
    int64_t units = value / 1000000000;
    int64_t fraction = value % 1000000000;

    if (fraction < 0) {
        fraction = -fraction;
    }

    if (value < 0 && units == 0) {
        snprintf(buf, ITEM_LABEL_LENGTH, "-0.%09" PRId64, fraction);
    }
    else {
        snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64 ".%09" PRId64, units, fraction);
    }

    globex_mdp3_decimal_places(buf);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
globex_mdp3_format_nullable_int32_127(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 127) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64, value);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
globex_mdp3_format_nullable_int32_2147483647(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 2147483647) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64, value);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
globex_mdp3_format_nullable_uint32_255(char *buf, uint32_t raw)
{
    uint64_t value = (uint32_t)raw;

    if (value == UINT8_MAX) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRIu64, value);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
globex_mdp3_format_nullable_uint32_4294967295(char *buf, uint32_t raw)
{
    uint64_t value = (uint32_t)raw;

    if (value == UINT32_MAX) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRIu64, value);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
globex_mdp3_format_nullable_uint32_65535(char *buf, uint32_t raw)
{
    uint64_t value = (uint32_t)raw;

    if (value == UINT16_MAX) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRIu64, value);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
globex_mdp3_format_nullable_uint64_18446744073709551615(char *buf, uint64_t raw)
{
    uint64_t value = (uint64_t)raw;

    if (value == UINT64_MAX) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRIu64, value);
}

/*
 * Globex Mdp3 Fields
 */

/* Access Key Id */
#define GLOBEX_MDP3_ACCESS_KEY_ID_FIX  39004
#define GLOBEX_MDP3_ACCESS_KEY_ID_SIZE 20

static unsigned
parse_globex_mdp3_access_key_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_access_key_id, tvb, offset, GLOBEX_MDP3_ACCESS_KEY_ID_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_ACCESS_KEY_ID_SIZE;
}

/* Aggressor Indicator */
#define GLOBEX_MDP3_AGGRESSOR_INDICATOR_FIX  1057
#define GLOBEX_MDP3_AGGRESSOR_INDICATOR_SIZE 1

static const value_string globex_mdp3_aggressor_indicator_vals[] = {
    { 0, "Not Aggressor" },
    { 1, "Aggressor" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
globex_mdp3_format_aggressor_indicator(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == UINT8_MAX) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, globex_mdp3_aggressor_indicator_vals, "Unknown"), value);
}

static unsigned
parse_globex_mdp3_aggressor_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_aggressor_indicator, tvb, offset, GLOBEX_MDP3_AGGRESSOR_INDICATOR_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_AGGRESSOR_INDICATOR_SIZE;
}

/* Aggressor Side */
#define GLOBEX_MDP3_AGGRESSOR_SIDE_FIX  5797
#define GLOBEX_MDP3_AGGRESSOR_SIDE_SIZE 1

static const value_string globex_mdp3_aggressor_side_vals[] = {
    { 0, "No Aggressor" },
    { 1, "Buy" },
    { 2, "Sell" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
globex_mdp3_format_aggressor_side(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == UINT8_MAX) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, globex_mdp3_aggressor_side_vals, "Unknown"), value);
}

static unsigned
parse_globex_mdp3_aggressor_side(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_aggressor_side, tvb, offset, GLOBEX_MDP3_AGGRESSOR_SIDE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_AGGRESSOR_SIDE_SIZE;
}

/* Alt Min Price Increment */
#define GLOBEX_MDP3_ALT_MIN_PRICE_INCREMENT_FIX  37739
#define GLOBEX_MDP3_ALT_MIN_PRICE_INCREMENT_SIZE 8

static unsigned
parse_globex_mdp3_alt_min_price_increment(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_alt_min_price_increment, tvb, offset, GLOBEX_MDP3_ALT_MIN_PRICE_INCREMENT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_ALT_MIN_PRICE_INCREMENT_SIZE;
}

/* Alt Min Quote Life */
#define GLOBEX_MDP3_ALT_MIN_QUOTE_LIFE_FIX  37738
#define GLOBEX_MDP3_ALT_MIN_QUOTE_LIFE_SIZE 4

static unsigned
parse_globex_mdp3_alt_min_quote_life(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_alt_min_quote_life, tvb, offset, GLOBEX_MDP3_ALT_MIN_QUOTE_LIFE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_ALT_MIN_QUOTE_LIFE_SIZE;
}

/* Alt Price Increment Constraint */
#define GLOBEX_MDP3_ALT_PRICE_INCREMENT_CONSTRAINT_FIX  37742
#define GLOBEX_MDP3_ALT_PRICE_INCREMENT_CONSTRAINT_SIZE 8

static unsigned
parse_globex_mdp3_alt_price_increment_constraint(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_alt_price_increment_constraint, tvb, offset, GLOBEX_MDP3_ALT_PRICE_INCREMENT_CONSTRAINT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_ALT_PRICE_INCREMENT_CONSTRAINT_SIZE;
}

/* Appl Id */
#define GLOBEX_MDP3_APPL_ID_FIX  1180
#define GLOBEX_MDP3_APPL_ID_SIZE 2

static unsigned
parse_globex_mdp3_appl_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_appl_id, tvb, offset, GLOBEX_MDP3_APPL_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_APPL_ID_SIZE;
}

/* Asset */
#define GLOBEX_MDP3_ASSET_FIX  6937
#define GLOBEX_MDP3_ASSET_SIZE 6

static unsigned
parse_globex_mdp3_asset(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_asset, tvb, offset, GLOBEX_MDP3_ASSET_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_ASSET_SIZE;
}

/* Block Length */
#define GLOBEX_MDP3_BLOCK_LENGTH_SIZE 2

static unsigned
parse_globex_mdp3_block_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_block_length, tvb, offset, GLOBEX_MDP3_BLOCK_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_BLOCK_LENGTH_SIZE;
}

/* Broken Date End */
#define GLOBEX_MDP3_BROKEN_DATE_END_FIX  6741
#define GLOBEX_MDP3_BROKEN_DATE_END_SIZE 2

static unsigned
parse_globex_mdp3_broken_date_end(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    uint64_t value = tvb_get_letohs(tvb, offset);

    if (value == UINT16_MAX) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_globex_mdp3_broken_date_end, tvb, offset, GLOBEX_MDP3_BROKEN_DATE_END_SIZE, &empty, "%s", "No Value");

        return offset + GLOBEX_MDP3_BROKEN_DATE_END_SIZE;
    }

    nstime_t date = { .secs = (time_t)value * 86400, .nsecs = 0 };

    proto_tree_add_time(tree, hf_globex_mdp3_broken_date_end, tvb, offset, GLOBEX_MDP3_BROKEN_DATE_END_SIZE, &date);

    return offset + GLOBEX_MDP3_BROKEN_DATE_END_SIZE;
}

/* Broken Date Guid */
#define GLOBEX_MDP3_BROKEN_DATE_GUID_FIX  39031
#define GLOBEX_MDP3_BROKEN_DATE_GUID_SIZE 8

static unsigned
parse_globex_mdp3_broken_date_guid(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_broken_date_guid, tvb, offset, GLOBEX_MDP3_BROKEN_DATE_GUID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_BROKEN_DATE_GUID_SIZE;
}

/* Broken Date Security Id */
#define GLOBEX_MDP3_BROKEN_DATE_SECURITY_ID_FIX  39027
#define GLOBEX_MDP3_BROKEN_DATE_SECURITY_ID_SIZE 4

static unsigned
parse_globex_mdp3_broken_date_security_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_broken_date_security_id, tvb, offset, GLOBEX_MDP3_BROKEN_DATE_SECURITY_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_BROKEN_DATE_SECURITY_ID_SIZE;
}

/* Broken Date Start */
#define GLOBEX_MDP3_BROKEN_DATE_START_FIX  6748
#define GLOBEX_MDP3_BROKEN_DATE_START_SIZE 2

static unsigned
parse_globex_mdp3_broken_date_start(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    uint64_t value = tvb_get_letohs(tvb, offset);

    if (value == UINT16_MAX) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_globex_mdp3_broken_date_start, tvb, offset, GLOBEX_MDP3_BROKEN_DATE_START_SIZE, &empty, "%s", "No Value");

        return offset + GLOBEX_MDP3_BROKEN_DATE_START_SIZE;
    }

    nstime_t date = { .secs = (time_t)value * 86400, .nsecs = 0 };

    proto_tree_add_time(tree, hf_globex_mdp3_broken_date_start, tvb, offset, GLOBEX_MDP3_BROKEN_DATE_START_SIZE, &date);

    return offset + GLOBEX_MDP3_BROKEN_DATE_START_SIZE;
}

/* Broken Date Term Type */
#define GLOBEX_MDP3_BROKEN_DATE_TERM_TYPE_FIX  6651
#define GLOBEX_MDP3_BROKEN_DATE_TERM_TYPE_SIZE 1

static unsigned
parse_globex_mdp3_broken_date_term_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_broken_date_term_type, tvb, offset, GLOBEX_MDP3_BROKEN_DATE_TERM_TYPE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_BROKEN_DATE_TERM_TYPE_SIZE;
}

/* Cfi Code */
#define GLOBEX_MDP3_CFI_CODE_FIX  461
#define GLOBEX_MDP3_CFI_CODE_SIZE 6

static unsigned
parse_globex_mdp3_cfi_code(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_cfi_code, tvb, offset, GLOBEX_MDP3_CFI_CODE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_CFI_CODE_SIZE;
}

/* Cleared Volume */
#define GLOBEX_MDP3_CLEARED_VOLUME_FIX  5791
#define GLOBEX_MDP3_CLEARED_VOLUME_SIZE 4

static unsigned
parse_globex_mdp3_cleared_volume(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_cleared_volume, tvb, offset, GLOBEX_MDP3_CLEARED_VOLUME_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_CLEARED_VOLUME_SIZE;
}

/* Collateral Market Price */
#define GLOBEX_MDP3_COLLATERAL_MARKET_PRICE_FIX  2689
#define GLOBEX_MDP3_COLLATERAL_MARKET_PRICE_SIZE 8

static unsigned
parse_globex_mdp3_collateral_market_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_collateral_market_price, tvb, offset, GLOBEX_MDP3_COLLATERAL_MARKET_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_COLLATERAL_MARKET_PRICE_SIZE;
}

/* Contract Multiplier */
#define GLOBEX_MDP3_CONTRACT_MULTIPLIER_FIX  231
#define GLOBEX_MDP3_CONTRACT_MULTIPLIER_SIZE 4

static unsigned
parse_globex_mdp3_contract_multiplier(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_contract_multiplier, tvb, offset, GLOBEX_MDP3_CONTRACT_MULTIPLIER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_CONTRACT_MULTIPLIER_SIZE;
}

/* Contract Multiplier Unit */
#define GLOBEX_MDP3_CONTRACT_MULTIPLIER_UNIT_FIX  1435
#define GLOBEX_MDP3_CONTRACT_MULTIPLIER_UNIT_SIZE 1

static unsigned
parse_globex_mdp3_contract_multiplier_unit(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_contract_multiplier_unit, tvb, offset, GLOBEX_MDP3_CONTRACT_MULTIPLIER_UNIT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_CONTRACT_MULTIPLIER_UNIT_SIZE;
}

/* Country Of Issue */
#define GLOBEX_MDP3_COUNTRY_OF_ISSUE_FIX  470
#define GLOBEX_MDP3_COUNTRY_OF_ISSUE_SIZE 2

static unsigned
parse_globex_mdp3_country_of_issue(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_country_of_issue, tvb, offset, GLOBEX_MDP3_COUNTRY_OF_ISSUE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_COUNTRY_OF_ISSUE_SIZE;
}

/* Coupon Day Count */
#define GLOBEX_MDP3_COUPON_DAY_COUNT_FIX  1950
#define GLOBEX_MDP3_COUPON_DAY_COUNT_SIZE 20

static unsigned
parse_globex_mdp3_coupon_day_count(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_coupon_day_count, tvb, offset, GLOBEX_MDP3_COUPON_DAY_COUNT_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_COUPON_DAY_COUNT_SIZE;
}

/* Coupon Frequency Period */
#define GLOBEX_MDP3_COUPON_FREQUENCY_PERIOD_FIX  1948
#define GLOBEX_MDP3_COUPON_FREQUENCY_PERIOD_SIZE 2

static unsigned
parse_globex_mdp3_coupon_frequency_period(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_coupon_frequency_period, tvb, offset, GLOBEX_MDP3_COUPON_FREQUENCY_PERIOD_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_COUPON_FREQUENCY_PERIOD_SIZE;
}

/* Coupon Frequency Unit */
#define GLOBEX_MDP3_COUPON_FREQUENCY_UNIT_FIX  1949
#define GLOBEX_MDP3_COUPON_FREQUENCY_UNIT_SIZE 3

static unsigned
parse_globex_mdp3_coupon_frequency_unit(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_coupon_frequency_unit, tvb, offset, GLOBEX_MDP3_COUPON_FREQUENCY_UNIT_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_COUPON_FREQUENCY_UNIT_SIZE;
}

/* Coupon Rate */
#define GLOBEX_MDP3_COUPON_RATE_FIX  223
#define GLOBEX_MDP3_COUPON_RATE_SIZE 8

static unsigned
parse_globex_mdp3_coupon_rate(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_coupon_rate, tvb, offset, GLOBEX_MDP3_COUPON_RATE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_COUPON_RATE_SIZE;
}

/* Currency */
#define GLOBEX_MDP3_CURRENCY_FIX  15
#define GLOBEX_MDP3_CURRENCY_SIZE 3

static unsigned
parse_globex_mdp3_currency(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_currency, tvb, offset, GLOBEX_MDP3_CURRENCY_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_CURRENCY_SIZE;
}

/* Current Chunk */
#define GLOBEX_MDP3_CURRENT_CHUNK_FIX  37710
#define GLOBEX_MDP3_CURRENT_CHUNK_SIZE 4

static unsigned
parse_globex_mdp3_current_chunk(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_current_chunk, tvb, offset, GLOBEX_MDP3_CURRENT_CHUNK_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_CURRENT_CHUNK_SIZE;
}

/* Dated Date */
#define GLOBEX_MDP3_DATED_DATE_FIX  873
#define GLOBEX_MDP3_DATED_DATE_SIZE 2

static unsigned
parse_globex_mdp3_dated_date(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    uint64_t value = tvb_get_letohs(tvb, offset);

    if (value == UINT16_MAX) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_globex_mdp3_dated_date, tvb, offset, GLOBEX_MDP3_DATED_DATE_SIZE, &empty, "%s", "No Value");

        return offset + GLOBEX_MDP3_DATED_DATE_SIZE;
    }

    nstime_t date = { .secs = (time_t)value * 86400, .nsecs = 0 };

    proto_tree_add_time(tree, hf_globex_mdp3_dated_date, tvb, offset, GLOBEX_MDP3_DATED_DATE_SIZE, &date);

    return offset + GLOBEX_MDP3_DATED_DATE_SIZE;
}

/* Day */
#define GLOBEX_MDP3_DAY_SIZE 1

static unsigned
parse_globex_mdp3_day(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_day, tvb, offset, GLOBEX_MDP3_DAY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_DAY_SIZE;
}

/* Decay Quantity */
#define GLOBEX_MDP3_DECAY_QUANTITY_FIX  5818
#define GLOBEX_MDP3_DECAY_QUANTITY_SIZE 4

static unsigned
parse_globex_mdp3_decay_quantity(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_decay_quantity, tvb, offset, GLOBEX_MDP3_DECAY_QUANTITY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_DECAY_QUANTITY_SIZE;
}

/* Decay Start Date */
#define GLOBEX_MDP3_DECAY_START_DATE_FIX  5819
#define GLOBEX_MDP3_DECAY_START_DATE_SIZE 2

static unsigned
parse_globex_mdp3_decay_start_date(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    uint64_t value = tvb_get_letohs(tvb, offset);

    if (value == UINT16_MAX) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_globex_mdp3_decay_start_date, tvb, offset, GLOBEX_MDP3_DECAY_START_DATE_SIZE, &empty, "%s", "No Value");

        return offset + GLOBEX_MDP3_DECAY_START_DATE_SIZE;
    }

    nstime_t date = { .secs = (time_t)value * 86400, .nsecs = 0 };

    proto_tree_add_time(tree, hf_globex_mdp3_decay_start_date, tvb, offset, GLOBEX_MDP3_DECAY_START_DATE_SIZE, &date);

    return offset + GLOBEX_MDP3_DECAY_START_DATE_SIZE;
}

/* Dirty Price */
#define GLOBEX_MDP3_DIRTY_PRICE_FIX  37001
#define GLOBEX_MDP3_DIRTY_PRICE_SIZE 8

static unsigned
parse_globex_mdp3_dirty_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_dirty_price, tvb, offset, GLOBEX_MDP3_DIRTY_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_DIRTY_PRICE_SIZE;
}

/* Display Factor */
#define GLOBEX_MDP3_DISPLAY_FACTOR_FIX  9787
#define GLOBEX_MDP3_DISPLAY_FACTOR_SIZE 8

static unsigned
parse_globex_mdp3_display_factor(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_display_factor, tvb, offset, GLOBEX_MDP3_DISPLAY_FACTOR_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_DISPLAY_FACTOR_SIZE;
}

/* Display Factor V19 */
#define GLOBEX_MDP3_DISPLAY_FACTOR_V19_FIX  9787
#define GLOBEX_MDP3_DISPLAY_FACTOR_V19_SIZE 8

static unsigned
parse_globex_mdp3_display_factor_v19(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_display_factor_v19, tvb, offset, GLOBEX_MDP3_DISPLAY_FACTOR_V19_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_DISPLAY_FACTOR_V19_SIZE;
}

/* Display Factor Ex */
#define GLOBEX_MDP3_DISPLAY_FACTOR_EX_FIX  9787
#define GLOBEX_MDP3_DISPLAY_FACTOR_EX_SIZE 8

static unsigned
parse_globex_mdp3_display_factor_ex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_display_factor_ex, tvb, offset, GLOBEX_MDP3_DISPLAY_FACTOR_EX_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_DISPLAY_FACTOR_EX_SIZE;
}

/* Encoding Type */
#define GLOBEX_MDP3_ENCODING_TYPE_SIZE 2

static const value_string globex_mdp3_encoding_type_vals[] = {
    { 51966, "Cme Sbe Message" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_encoding_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_encoding_type, tvb, offset, GLOBEX_MDP3_ENCODING_TYPE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_ENCODING_TYPE_SIZE;
}

/* End Date */
#define GLOBEX_MDP3_END_DATE_FIX  917
#define GLOBEX_MDP3_END_DATE_SIZE 2

static unsigned
parse_globex_mdp3_end_date(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    uint64_t value = tvb_get_letohs(tvb, offset);

    if (value == UINT16_MAX) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_globex_mdp3_end_date, tvb, offset, GLOBEX_MDP3_END_DATE_SIZE, &empty, "%s", "No Value");

        return offset + GLOBEX_MDP3_END_DATE_SIZE;
    }

    nstime_t date = { .secs = (time_t)value * 86400, .nsecs = 0 };

    proto_tree_add_time(tree, hf_globex_mdp3_end_date, tvb, offset, GLOBEX_MDP3_END_DATE_SIZE, &date);

    return offset + GLOBEX_MDP3_END_DATE_SIZE;
}

/* Error Codes */
#define GLOBEX_MDP3_ERROR_CODES_FIX  39012
#define GLOBEX_MDP3_ERROR_CODES_SIZE 1

static const value_string globex_mdp3_error_codes_vals[] = {
    { 0, "Hmac Reject" },
    { 1, "Invalid Value" },
    { 2, "Slow Connection" },
    { 3, "Other" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_error_codes(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_error_codes, tvb, offset, GLOBEX_MDP3_ERROR_CODES_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_ERROR_CODES_SIZE;
}

/* Event Time */
#define GLOBEX_MDP3_EVENT_TIME_FIX  1145
#define GLOBEX_MDP3_EVENT_TIME_SIZE 8

static unsigned
parse_globex_mdp3_event_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_event_time, tvb, offset, GLOBEX_MDP3_EVENT_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_EVENT_TIME_SIZE;
}

/* Event Type */
#define GLOBEX_MDP3_EVENT_TYPE_FIX  865
#define GLOBEX_MDP3_EVENT_TYPE_SIZE 1

static const value_string globex_mdp3_event_type_vals[] = {
    { 5, "Activation" },
    { 7, "Last Eligible Trade Date" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_event_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_event_type, tvb, offset, GLOBEX_MDP3_EVENT_TYPE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_EVENT_TYPE_SIZE;
}

/* Financial Instrument Full Name */
#define GLOBEX_MDP3_FINANCIAL_INSTRUMENT_FULL_NAME_FIX  2714
#define GLOBEX_MDP3_FINANCIAL_INSTRUMENT_FULL_NAME_SIZE 35

static unsigned
parse_globex_mdp3_financial_instrument_full_name(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_financial_instrument_full_name, tvb, offset, GLOBEX_MDP3_FINANCIAL_INSTRUMENT_FULL_NAME_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_FINANCIAL_INSTRUMENT_FULL_NAME_SIZE;
}

/* Firm */
#define GLOBEX_MDP3_FIRM_FIX  39007
#define GLOBEX_MDP3_FIRM_SIZE 5

static unsigned
parse_globex_mdp3_firm(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_firm, tvb, offset, GLOBEX_MDP3_FIRM_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_FIRM_SIZE;
}

/* Fix Rate Local Time */
#define GLOBEX_MDP3_FIX_RATE_LOCAL_TIME_FIX  37726
#define GLOBEX_MDP3_FIX_RATE_LOCAL_TIME_SIZE 8

static unsigned
parse_globex_mdp3_fix_rate_local_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_fix_rate_local_time, tvb, offset, GLOBEX_MDP3_FIX_RATE_LOCAL_TIME_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_FIX_RATE_LOCAL_TIME_SIZE;
}

/* Fix Rate Local Time Zone */
#define GLOBEX_MDP3_FIX_RATE_LOCAL_TIME_ZONE_FIX  37727
#define GLOBEX_MDP3_FIX_RATE_LOCAL_TIME_ZONE_SIZE 20

static unsigned
parse_globex_mdp3_fix_rate_local_time_zone(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_fix_rate_local_time_zone, tvb, offset, GLOBEX_MDP3_FIX_RATE_LOCAL_TIME_ZONE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_FIX_RATE_LOCAL_TIME_ZONE_SIZE;
}

/* Flow Schedule Type */
#define GLOBEX_MDP3_FLOW_SCHEDULE_TYPE_FIX  1439
#define GLOBEX_MDP3_FLOW_SCHEDULE_TYPE_SIZE 1

static unsigned
parse_globex_mdp3_flow_schedule_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_flow_schedule_type, tvb, offset, GLOBEX_MDP3_FLOW_SCHEDULE_TYPE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_FLOW_SCHEDULE_TYPE_SIZE;
}

/* Fx Benchmark Rate Fix */
#define GLOBEX_MDP3_FX_BENCHMARK_RATE_FIX_FIX  2796
#define GLOBEX_MDP3_FX_BENCHMARK_RATE_FIX_SIZE 20

static unsigned
parse_globex_mdp3_fx_benchmark_rate_fix(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_fx_benchmark_rate_fix, tvb, offset, GLOBEX_MDP3_FX_BENCHMARK_RATE_FIX_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_FX_BENCHMARK_RATE_FIX_SIZE;
}

/* Fx Currency Symbol */
#define GLOBEX_MDP3_FX_CURRENCY_SYMBOL_FIX  37725
#define GLOBEX_MDP3_FX_CURRENCY_SYMBOL_SIZE 7

static unsigned
parse_globex_mdp3_fx_currency_symbol(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_fx_currency_symbol, tvb, offset, GLOBEX_MDP3_FX_CURRENCY_SYMBOL_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_FX_CURRENCY_SYMBOL_SIZE;
}

/* Fx Min Lot Size */
#define GLOBEX_MDP3_FX_MIN_LOT_SIZE_FIX  1231
#define GLOBEX_MDP3_FX_MIN_LOT_SIZE_SIZE 8

static unsigned
parse_globex_mdp3_fx_min_lot_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_fx_min_lot_size, tvb, offset, GLOBEX_MDP3_FX_MIN_LOT_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_FX_MIN_LOT_SIZE_SIZE;
}

/* Halt Reason */
#define GLOBEX_MDP3_HALT_REASON_FIX  327
#define GLOBEX_MDP3_HALT_REASON_SIZE 1

static const value_string globex_mdp3_halt_reason_vals[] = {
    { 0, "Group Schedule" },
    { 1, "Surveillance Intervention" },
    { 2, "Market Event" },
    { 3, "Instrument Activation" },
    { 4, "Instrument Expiration" },
    { 5, "Unknown" },
    { 6, "Recovery In Process" },
    { 7, "Trade Date Roll" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_halt_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_halt_reason, tvb, offset, GLOBEX_MDP3_HALT_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_HALT_REASON_SIZE;
}

/* Heart Bt Int */
#define GLOBEX_MDP3_HEART_BT_INT_FIX  108
#define GLOBEX_MDP3_HEART_BT_INT_SIZE 1

static unsigned
parse_globex_mdp3_heart_bt_int(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_heart_bt_int, tvb, offset, GLOBEX_MDP3_HEART_BT_INT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_HEART_BT_INT_SIZE;
}

/* High Limit Price */
#define GLOBEX_MDP3_HIGH_LIMIT_PRICE_FIX  1149
#define GLOBEX_MDP3_HIGH_LIMIT_PRICE_SIZE 8

static unsigned
parse_globex_mdp3_high_limit_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_high_limit_price, tvb, offset, GLOBEX_MDP3_HIGH_LIMIT_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_HIGH_LIMIT_PRICE_SIZE;
}

/* High Limit Price V19 */
#define GLOBEX_MDP3_HIGH_LIMIT_PRICE_V19_FIX  1149
#define GLOBEX_MDP3_HIGH_LIMIT_PRICE_V19_SIZE 8

static unsigned
parse_globex_mdp3_high_limit_price_v19(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_high_limit_price_v19, tvb, offset, GLOBEX_MDP3_HIGH_LIMIT_PRICE_V19_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_HIGH_LIMIT_PRICE_V19_SIZE;
}

/* High Limit Price Ex */
#define GLOBEX_MDP3_HIGH_LIMIT_PRICE_EX_FIX  1149
#define GLOBEX_MDP3_HIGH_LIMIT_PRICE_EX_SIZE 8

static unsigned
parse_globex_mdp3_high_limit_price_ex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_high_limit_price_ex, tvb, offset, GLOBEX_MDP3_HIGH_LIMIT_PRICE_EX_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_HIGH_LIMIT_PRICE_EX_SIZE;
}

/* Hmac Signature */
#define GLOBEX_MDP3_HMAC_SIGNATURE_FIX  39005
#define GLOBEX_MDP3_HMAC_SIGNATURE_SIZE 32

static unsigned
parse_globex_mdp3_hmac_signature(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_hmac_signature, tvb, offset, GLOBEX_MDP3_HMAC_SIGNATURE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_HMAC_SIGNATURE_SIZE;
}

/* Instrument Guid */
#define GLOBEX_MDP3_INSTRUMENT_GUID_FIX  37513
#define GLOBEX_MDP3_INSTRUMENT_GUID_SIZE 8

static unsigned
parse_globex_mdp3_instrument_guid(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_instrument_guid, tvb, offset, GLOBEX_MDP3_INSTRUMENT_GUID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_INSTRUMENT_GUID_SIZE;
}

/* Intervening Days */
#define GLOBEX_MDP3_INTERVENING_DAYS_FIX  37730
#define GLOBEX_MDP3_INTERVENING_DAYS_SIZE 2

static unsigned
parse_globex_mdp3_intervening_days(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_intervening_days, tvb, offset, GLOBEX_MDP3_INTERVENING_DAYS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_INTERVENING_DAYS_SIZE;
}

/* Issue Date */
#define GLOBEX_MDP3_ISSUE_DATE_FIX  225
#define GLOBEX_MDP3_ISSUE_DATE_SIZE 2

static unsigned
parse_globex_mdp3_issue_date(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    uint64_t value = tvb_get_letohs(tvb, offset);

    if (value == UINT16_MAX) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_globex_mdp3_issue_date, tvb, offset, GLOBEX_MDP3_ISSUE_DATE_SIZE, &empty, "%s", "No Value");

        return offset + GLOBEX_MDP3_ISSUE_DATE_SIZE;
    }

    nstime_t date = { .secs = (time_t)value * 86400, .nsecs = 0 };

    proto_tree_add_time(tree, hf_globex_mdp3_issue_date, tvb, offset, GLOBEX_MDP3_ISSUE_DATE_SIZE, &date);

    return offset + GLOBEX_MDP3_ISSUE_DATE_SIZE;
}

/* Issuer */
#define GLOBEX_MDP3_ISSUER_FIX  106
#define GLOBEX_MDP3_ISSUER_SIZE 25

static unsigned
parse_globex_mdp3_issuer(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_issuer, tvb, offset, GLOBEX_MDP3_ISSUER_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_ISSUER_SIZE;
}

/* Last Msg Seq Num Processed */
#define GLOBEX_MDP3_LAST_MSG_SEQ_NUM_PROCESSED_FIX  369
#define GLOBEX_MDP3_LAST_MSG_SEQ_NUM_PROCESSED_SIZE 4

static unsigned
parse_globex_mdp3_last_msg_seq_num_processed(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_last_msg_seq_num_processed, tvb, offset, GLOBEX_MDP3_LAST_MSG_SEQ_NUM_PROCESSED_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_LAST_MSG_SEQ_NUM_PROCESSED_SIZE;
}

/* Last Qty */
#define GLOBEX_MDP3_LAST_QTY_FIX  32
#define GLOBEX_MDP3_LAST_QTY_SIZE 4

static unsigned
parse_globex_mdp3_last_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_last_qty, tvb, offset, GLOBEX_MDP3_LAST_QTY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_LAST_QTY_SIZE;
}

/* Last Update Time */
#define GLOBEX_MDP3_LAST_UPDATE_TIME_FIX  779
#define GLOBEX_MDP3_LAST_UPDATE_TIME_SIZE 8

static unsigned
parse_globex_mdp3_last_update_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_last_update_time, tvb, offset, GLOBEX_MDP3_LAST_UPDATE_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_LAST_UPDATE_TIME_SIZE;
}

/* Leg Option Delta */
#define GLOBEX_MDP3_LEG_OPTION_DELTA_FIX  1017
#define GLOBEX_MDP3_LEG_OPTION_DELTA_SIZE 4

static unsigned
parse_globex_mdp3_leg_option_delta(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_leg_option_delta, tvb, offset, GLOBEX_MDP3_LEG_OPTION_DELTA_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_LEG_OPTION_DELTA_SIZE;
}

/* Leg Price */
#define GLOBEX_MDP3_LEG_PRICE_FIX  566
#define GLOBEX_MDP3_LEG_PRICE_SIZE 8

static unsigned
parse_globex_mdp3_leg_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_leg_price, tvb, offset, GLOBEX_MDP3_LEG_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_LEG_PRICE_SIZE;
}

/* Leg Price V19 */
#define GLOBEX_MDP3_LEG_PRICE_V19_FIX  566
#define GLOBEX_MDP3_LEG_PRICE_V19_SIZE 8

static unsigned
parse_globex_mdp3_leg_price_v19(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_leg_price_v19, tvb, offset, GLOBEX_MDP3_LEG_PRICE_V19_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_LEG_PRICE_V19_SIZE;
}

/* Leg Price Ex */
#define GLOBEX_MDP3_LEG_PRICE_EX_FIX  566
#define GLOBEX_MDP3_LEG_PRICE_EX_SIZE 8

static unsigned
parse_globex_mdp3_leg_price_ex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_leg_price_ex, tvb, offset, GLOBEX_MDP3_LEG_PRICE_EX_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_LEG_PRICE_EX_SIZE;
}

/* Leg Ratio Qty */
#define GLOBEX_MDP3_LEG_RATIO_QTY_FIX  623
#define GLOBEX_MDP3_LEG_RATIO_QTY_SIZE 1

static unsigned
parse_globex_mdp3_leg_ratio_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_leg_ratio_qty, tvb, offset, GLOBEX_MDP3_LEG_RATIO_QTY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_LEG_RATIO_QTY_SIZE;
}

/* Leg Security Id */
#define GLOBEX_MDP3_LEG_SECURITY_ID_FIX  602
#define GLOBEX_MDP3_LEG_SECURITY_ID_SIZE 4

static unsigned
parse_globex_mdp3_leg_security_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_leg_security_id, tvb, offset, GLOBEX_MDP3_LEG_SECURITY_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_LEG_SECURITY_ID_SIZE;
}

/* Leg Side */
#define GLOBEX_MDP3_LEG_SIDE_FIX  624
#define GLOBEX_MDP3_LEG_SIDE_SIZE 1

static const value_string globex_mdp3_leg_side_vals[] = {
    { 1, "Buy Side" },
    { 2, "Sell Side" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_leg_side(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_leg_side, tvb, offset, GLOBEX_MDP3_LEG_SIDE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_LEG_SIDE_SIZE;
}

/* Logout Text */
#define GLOBEX_MDP3_LOGOUT_TEXT_FIX  58
#define GLOBEX_MDP3_LOGOUT_TEXT_SIZE 180

static unsigned
parse_globex_mdp3_logout_text(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_logout_text, tvb, offset, GLOBEX_MDP3_LOGOUT_TEXT_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_LOGOUT_TEXT_SIZE;
}

/* Lot Type */
#define GLOBEX_MDP3_LOT_TYPE_FIX  1093
#define GLOBEX_MDP3_LOT_TYPE_SIZE 1

static unsigned
parse_globex_mdp3_lot_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_lot_type, tvb, offset, GLOBEX_MDP3_LOT_TYPE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_LOT_TYPE_SIZE;
}

/* Low Limit Price */
#define GLOBEX_MDP3_LOW_LIMIT_PRICE_FIX  1148
#define GLOBEX_MDP3_LOW_LIMIT_PRICE_SIZE 8

static unsigned
parse_globex_mdp3_low_limit_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_low_limit_price, tvb, offset, GLOBEX_MDP3_LOW_LIMIT_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_LOW_LIMIT_PRICE_SIZE;
}

/* Low Limit Price V19 */
#define GLOBEX_MDP3_LOW_LIMIT_PRICE_V19_FIX  1148
#define GLOBEX_MDP3_LOW_LIMIT_PRICE_V19_SIZE 8

static unsigned
parse_globex_mdp3_low_limit_price_v19(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_low_limit_price_v19, tvb, offset, GLOBEX_MDP3_LOW_LIMIT_PRICE_V19_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_LOW_LIMIT_PRICE_V19_SIZE;
}

/* Low Limit Price Ex */
#define GLOBEX_MDP3_LOW_LIMIT_PRICE_EX_FIX  1148
#define GLOBEX_MDP3_LOW_LIMIT_PRICE_EX_SIZE 8

static unsigned
parse_globex_mdp3_low_limit_price_ex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_low_limit_price_ex, tvb, offset, GLOBEX_MDP3_LOW_LIMIT_PRICE_EX_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_LOW_LIMIT_PRICE_EX_SIZE;
}

/* Main Fraction */
#define GLOBEX_MDP3_MAIN_FRACTION_FIX  37702
#define GLOBEX_MDP3_MAIN_FRACTION_SIZE 1

static unsigned
parse_globex_mdp3_main_fraction(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_main_fraction, tvb, offset, GLOBEX_MDP3_MAIN_FRACTION_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MAIN_FRACTION_SIZE;
}

/* Market Depth */
#define GLOBEX_MDP3_MARKET_DEPTH_FIX  264
#define GLOBEX_MDP3_MARKET_DEPTH_SIZE 1

static unsigned
parse_globex_mdp3_market_depth(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_market_depth, tvb, offset, GLOBEX_MDP3_MARKET_DEPTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MARKET_DEPTH_SIZE;
}

/* Market Segment Id */
#define GLOBEX_MDP3_MARKET_SEGMENT_ID_FIX  1300
#define GLOBEX_MDP3_MARKET_SEGMENT_ID_SIZE 1

static unsigned
parse_globex_mdp3_market_segment_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_market_segment_id, tvb, offset, GLOBEX_MDP3_MARKET_SEGMENT_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MARKET_SEGMENT_ID_SIZE;
}

/* Market Set */
#define GLOBEX_MDP3_MARKET_SET_FIX  37722
#define GLOBEX_MDP3_MARKET_SET_SIZE 6

static unsigned
parse_globex_mdp3_market_set(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_market_set, tvb, offset, GLOBEX_MDP3_MARKET_SET_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_MARKET_SET_SIZE;
}

/* Match Algorithm */
#define GLOBEX_MDP3_MATCH_ALGORITHM_FIX  1142
#define GLOBEX_MDP3_MATCH_ALGORITHM_SIZE 1

static unsigned
parse_globex_mdp3_match_algorithm(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_match_algorithm, tvb, offset, GLOBEX_MDP3_MATCH_ALGORITHM_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_MATCH_ALGORITHM_SIZE;
}

/* Maturity Date */
#define GLOBEX_MDP3_MATURITY_DATE_FIX  541
#define GLOBEX_MDP3_MATURITY_DATE_SIZE 2

static unsigned
parse_globex_mdp3_maturity_date(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    uint64_t value = tvb_get_letohs(tvb, offset);

    if (value == UINT16_MAX) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_globex_mdp3_maturity_date, tvb, offset, GLOBEX_MDP3_MATURITY_DATE_SIZE, &empty, "%s", "No Value");

        return offset + GLOBEX_MDP3_MATURITY_DATE_SIZE;
    }

    nstime_t date = { .secs = (time_t)value * 86400, .nsecs = 0 };

    proto_tree_add_time(tree, hf_globex_mdp3_maturity_date, tvb, offset, GLOBEX_MDP3_MATURITY_DATE_SIZE, &date);

    return offset + GLOBEX_MDP3_MATURITY_DATE_SIZE;
}

/* Max Bid Ask Constraint */
#define GLOBEX_MDP3_MAX_BID_ASK_CONSTRAINT_FIX  37743
#define GLOBEX_MDP3_MAX_BID_ASK_CONSTRAINT_SIZE 8

static unsigned
parse_globex_mdp3_max_bid_ask_constraint(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_max_bid_ask_constraint, tvb, offset, GLOBEX_MDP3_MAX_BID_ASK_CONSTRAINT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MAX_BID_ASK_CONSTRAINT_SIZE;
}

/* Max No Of Substitutions */
#define GLOBEX_MDP3_MAX_NO_OF_SUBSTITUTIONS_FIX  37715
#define GLOBEX_MDP3_MAX_NO_OF_SUBSTITUTIONS_SIZE 1

static unsigned
parse_globex_mdp3_max_no_of_substitutions(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_max_no_of_substitutions, tvb, offset, GLOBEX_MDP3_MAX_NO_OF_SUBSTITUTIONS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MAX_NO_OF_SUBSTITUTIONS_SIZE;
}

/* Max Price Discretion Offset */
#define GLOBEX_MDP3_MAX_PRICE_DISCRETION_OFFSET_FIX  37728
#define GLOBEX_MDP3_MAX_PRICE_DISCRETION_OFFSET_SIZE 8

static unsigned
parse_globex_mdp3_max_price_discretion_offset(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_max_price_discretion_offset, tvb, offset, GLOBEX_MDP3_MAX_PRICE_DISCRETION_OFFSET_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MAX_PRICE_DISCRETION_OFFSET_SIZE;
}

/* Max Price Variation */
#define GLOBEX_MDP3_MAX_PRICE_VARIATION_FIX  1143
#define GLOBEX_MDP3_MAX_PRICE_VARIATION_SIZE 8

static unsigned
parse_globex_mdp3_max_price_variation(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_max_price_variation, tvb, offset, GLOBEX_MDP3_MAX_PRICE_VARIATION_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MAX_PRICE_VARIATION_SIZE;
}

/* Max Price Variation V19 */
#define GLOBEX_MDP3_MAX_PRICE_VARIATION_V19_FIX  1143
#define GLOBEX_MDP3_MAX_PRICE_VARIATION_V19_SIZE 8

static unsigned
parse_globex_mdp3_max_price_variation_v19(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_max_price_variation_v19, tvb, offset, GLOBEX_MDP3_MAX_PRICE_VARIATION_V19_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MAX_PRICE_VARIATION_V19_SIZE;
}

/* Max Price Variation Ex */
#define GLOBEX_MDP3_MAX_PRICE_VARIATION_EX_FIX  1143
#define GLOBEX_MDP3_MAX_PRICE_VARIATION_EX_SIZE 8

static unsigned
parse_globex_mdp3_max_price_variation_ex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_max_price_variation_ex, tvb, offset, GLOBEX_MDP3_MAX_PRICE_VARIATION_EX_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MAX_PRICE_VARIATION_EX_SIZE;
}

/* Max Trade Vol */
#define GLOBEX_MDP3_MAX_TRADE_VOL_FIX  1140
#define GLOBEX_MDP3_MAX_TRADE_VOL_SIZE 4

static unsigned
parse_globex_mdp3_max_trade_vol(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_max_trade_vol, tvb, offset, GLOBEX_MDP3_MAX_TRADE_VOL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MAX_TRADE_VOL_SIZE;
}

/* Md Display Qty */
#define GLOBEX_MDP3_MD_DISPLAY_QTY_FIX  37706
#define GLOBEX_MDP3_MD_DISPLAY_QTY_SIZE 4

static unsigned
parse_globex_mdp3_md_display_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_display_qty, tvb, offset, GLOBEX_MDP3_MD_DISPLAY_QTY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_DISPLAY_QTY_SIZE;
}

/* Md Display Qty Optional */
#define GLOBEX_MDP3_MD_DISPLAY_QTY_OPTIONAL_FIX  37706
#define GLOBEX_MDP3_MD_DISPLAY_QTY_OPTIONAL_SIZE 4

static unsigned
parse_globex_mdp3_md_display_qty_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_display_qty_optional, tvb, offset, GLOBEX_MDP3_MD_DISPLAY_QTY_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_DISPLAY_QTY_OPTIONAL_SIZE;
}

/* Md Entry Px */
#define GLOBEX_MDP3_MD_ENTRY_PX_FIX  270
#define GLOBEX_MDP3_MD_ENTRY_PX_SIZE 8

static unsigned
parse_globex_mdp3_md_entry_px(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_entry_px, tvb, offset, GLOBEX_MDP3_MD_ENTRY_PX_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_ENTRY_PX_SIZE;
}

/* Md Entry Px Ex */
#define GLOBEX_MDP3_MD_ENTRY_PX_EX_FIX  270
#define GLOBEX_MDP3_MD_ENTRY_PX_EX_SIZE 8

static unsigned
parse_globex_mdp3_md_entry_px_ex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_entry_px_ex, tvb, offset, GLOBEX_MDP3_MD_ENTRY_PX_EX_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_ENTRY_PX_EX_SIZE;
}

/* Md Entry Px Optional */
#define GLOBEX_MDP3_MD_ENTRY_PX_OPTIONAL_FIX  270
#define GLOBEX_MDP3_MD_ENTRY_PX_OPTIONAL_SIZE 8

static unsigned
parse_globex_mdp3_md_entry_px_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_entry_px_optional, tvb, offset, GLOBEX_MDP3_MD_ENTRY_PX_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_ENTRY_PX_OPTIONAL_SIZE;
}

/* Md Entry Px Optional Ex */
#define GLOBEX_MDP3_MD_ENTRY_PX_OPTIONAL_EX_FIX  270
#define GLOBEX_MDP3_MD_ENTRY_PX_OPTIONAL_EX_SIZE 8

static unsigned
parse_globex_mdp3_md_entry_px_optional_ex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_entry_px_optional_ex, tvb, offset, GLOBEX_MDP3_MD_ENTRY_PX_OPTIONAL_EX_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_ENTRY_PX_OPTIONAL_EX_SIZE;
}

/* Md Entry Size */
#define GLOBEX_MDP3_MD_ENTRY_SIZE_FIX  271
#define GLOBEX_MDP3_MD_ENTRY_SIZE_SIZE 8

static unsigned
parse_globex_mdp3_md_entry_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_entry_size, tvb, offset, GLOBEX_MDP3_MD_ENTRY_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_ENTRY_SIZE_SIZE;
}

/* Md Entry Size V18 */
#define GLOBEX_MDP3_MD_ENTRY_SIZE_V18_FIX  271
#define GLOBEX_MDP3_MD_ENTRY_SIZE_V18_SIZE 4

static unsigned
parse_globex_mdp3_md_entry_size_v18(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_entry_size_v18, tvb, offset, GLOBEX_MDP3_MD_ENTRY_SIZE_V18_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_ENTRY_SIZE_V18_SIZE;
}

/* Md Entry Size Optional */
#define GLOBEX_MDP3_MD_ENTRY_SIZE_OPTIONAL_FIX  271
#define GLOBEX_MDP3_MD_ENTRY_SIZE_OPTIONAL_SIZE 8

static unsigned
parse_globex_mdp3_md_entry_size_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_entry_size_optional, tvb, offset, GLOBEX_MDP3_MD_ENTRY_SIZE_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_ENTRY_SIZE_OPTIONAL_SIZE;
}

/* Md Entry Size Optional V18 */
#define GLOBEX_MDP3_MD_ENTRY_SIZE_OPTIONAL_V18_FIX  271
#define GLOBEX_MDP3_MD_ENTRY_SIZE_OPTIONAL_V18_SIZE 4

static unsigned
parse_globex_mdp3_md_entry_size_optional_v18(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_entry_size_optional_v18, tvb, offset, GLOBEX_MDP3_MD_ENTRY_SIZE_OPTIONAL_V18_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_ENTRY_SIZE_OPTIONAL_V18_SIZE;
}

/* Md Entry Size Short */
#define GLOBEX_MDP3_MD_ENTRY_SIZE_SHORT_FIX  271
#define GLOBEX_MDP3_MD_ENTRY_SIZE_SHORT_SIZE 4

static unsigned
parse_globex_mdp3_md_entry_size_short(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_entry_size_short, tvb, offset, GLOBEX_MDP3_MD_ENTRY_SIZE_SHORT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_ENTRY_SIZE_SHORT_SIZE;
}

/* Md Entry Size Short Optional */
#define GLOBEX_MDP3_MD_ENTRY_SIZE_SHORT_OPTIONAL_FIX  271
#define GLOBEX_MDP3_MD_ENTRY_SIZE_SHORT_OPTIONAL_SIZE 4

static unsigned
parse_globex_mdp3_md_entry_size_short_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_entry_size_short_optional, tvb, offset, GLOBEX_MDP3_MD_ENTRY_SIZE_SHORT_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_ENTRY_SIZE_SHORT_OPTIONAL_SIZE;
}

/* Md Entry Type */
#define GLOBEX_MDP3_MD_ENTRY_TYPE_FIX  269
#define GLOBEX_MDP3_MD_ENTRY_TYPE_SIZE 1

static const value_string globex_mdp3_md_entry_type_vals[] = {
    { '0', "Bid" },
    { '1', "Offer" },
    { '2', "Trade" },
    { '4', "Open Price" },
    { '6', "Settlement Price" },
    { '7', "Trading Session High Price" },
    { '8', "Trading Session Low Price" },
    { '9', "Vwap" },
    { 'B', "Cleared Volume" },
    { 'C', "Open Interest" },
    { 'E', "Implied Bid" },
    { 'F', "Implied Offer" },
    { 'J', "Book Reset" },
    { 'N', "Session High Bid" },
    { 'O', "Session Low Offer" },
    { 'W', "Fixing Price" },
    { 'e', "Electronic Volume" },
    { 'g', "Threshold Limitsand Price Band Variation" },
    { 'w', "Market Best Offer" },
    { 'x', "Market Best Bid" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_md_entry_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_entry_type, tvb, offset, GLOBEX_MDP3_MD_ENTRY_TYPE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_MD_ENTRY_TYPE_SIZE;
}

/* Md Entry Type Book */
#define GLOBEX_MDP3_MD_ENTRY_TYPE_BOOK_FIX  269
#define GLOBEX_MDP3_MD_ENTRY_TYPE_BOOK_SIZE 1

static const value_string globex_mdp3_md_entry_type_book_vals[] = {
    { '0', "Bid" },
    { '1', "Offer" },
    { 'E', "Implied Bid" },
    { 'F', "Implied Offer" },
    { 'J', "Book Reset" },
    { 'w', "Market Best Offer" },
    { 'x', "Market Best Bid" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_md_entry_type_book(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_entry_type_book, tvb, offset, GLOBEX_MDP3_MD_ENTRY_TYPE_BOOK_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_MD_ENTRY_TYPE_BOOK_SIZE;
}

/* Md Entry Type Daily Statistics */
#define GLOBEX_MDP3_MD_ENTRY_TYPE_DAILY_STATISTICS_FIX  269
#define GLOBEX_MDP3_MD_ENTRY_TYPE_DAILY_STATISTICS_SIZE 1

static const value_string globex_mdp3_md_entry_type_daily_statistics_vals[] = {
    { '6', "Settlement Price" },
    { 'B', "Cleared Volume" },
    { 'C', "Open Interest" },
    { 'W', "Fixing Price" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_md_entry_type_daily_statistics(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_entry_type_daily_statistics, tvb, offset, GLOBEX_MDP3_MD_ENTRY_TYPE_DAILY_STATISTICS_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_MD_ENTRY_TYPE_DAILY_STATISTICS_SIZE;
}

/* Md Entry Type Statistics */
#define GLOBEX_MDP3_MD_ENTRY_TYPE_STATISTICS_FIX  269
#define GLOBEX_MDP3_MD_ENTRY_TYPE_STATISTICS_SIZE 1

static const value_string globex_mdp3_md_entry_type_statistics_vals[] = {
    { '4', "Open Price" },
    { '7', "High Trade" },
    { '8', "Low Trade" },
    { '9', "Vwap" },
    { 'N', "Highest Bid" },
    { 'O', "Lowest Offer" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_md_entry_type_statistics(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_entry_type_statistics, tvb, offset, GLOBEX_MDP3_MD_ENTRY_TYPE_STATISTICS_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_MD_ENTRY_TYPE_STATISTICS_SIZE;
}

/* Md Feed Type */
#define GLOBEX_MDP3_MD_FEED_TYPE_FIX  1022
#define GLOBEX_MDP3_MD_FEED_TYPE_SIZE 3

static unsigned
parse_globex_mdp3_md_feed_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_feed_type, tvb, offset, GLOBEX_MDP3_MD_FEED_TYPE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_MD_FEED_TYPE_SIZE;
}

/* Md Order Priority */
#define GLOBEX_MDP3_MD_ORDER_PRIORITY_FIX  37707
#define GLOBEX_MDP3_MD_ORDER_PRIORITY_SIZE 8

static unsigned
parse_globex_mdp3_md_order_priority(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_order_priority, tvb, offset, GLOBEX_MDP3_MD_ORDER_PRIORITY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_ORDER_PRIORITY_SIZE;
}

/* Md Order Priority V19 */
#define GLOBEX_MDP3_MD_ORDER_PRIORITY_V19_FIX  37707
#define GLOBEX_MDP3_MD_ORDER_PRIORITY_V19_SIZE 8

static unsigned
parse_globex_mdp3_md_order_priority_v19(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_order_priority_v19, tvb, offset, GLOBEX_MDP3_MD_ORDER_PRIORITY_V19_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_ORDER_PRIORITY_V19_SIZE;
}

/* Md Order Priority Optional */
#define GLOBEX_MDP3_MD_ORDER_PRIORITY_OPTIONAL_FIX  37707
#define GLOBEX_MDP3_MD_ORDER_PRIORITY_OPTIONAL_SIZE 8

static unsigned
parse_globex_mdp3_md_order_priority_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_order_priority_optional, tvb, offset, GLOBEX_MDP3_MD_ORDER_PRIORITY_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_ORDER_PRIORITY_OPTIONAL_SIZE;
}

/* Md Price Level */
#define GLOBEX_MDP3_MD_PRICE_LEVEL_FIX  1023
#define GLOBEX_MDP3_MD_PRICE_LEVEL_SIZE 1

static unsigned
parse_globex_mdp3_md_price_level(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_price_level, tvb, offset, GLOBEX_MDP3_MD_PRICE_LEVEL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_PRICE_LEVEL_SIZE;
}

/* Md Price Level Optional */
#define GLOBEX_MDP3_MD_PRICE_LEVEL_OPTIONAL_FIX  1023
#define GLOBEX_MDP3_MD_PRICE_LEVEL_OPTIONAL_SIZE 1

static unsigned
parse_globex_mdp3_md_price_level_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_price_level_optional, tvb, offset, GLOBEX_MDP3_MD_PRICE_LEVEL_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_PRICE_LEVEL_OPTIONAL_SIZE;
}

/* Md Price Level Unsigned Optional */
#define GLOBEX_MDP3_MD_PRICE_LEVEL_UNSIGNED_OPTIONAL_FIX  1023
#define GLOBEX_MDP3_MD_PRICE_LEVEL_UNSIGNED_OPTIONAL_SIZE 1

static unsigned
parse_globex_mdp3_md_price_level_unsigned_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_price_level_unsigned_optional, tvb, offset, GLOBEX_MDP3_MD_PRICE_LEVEL_UNSIGNED_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_PRICE_LEVEL_UNSIGNED_OPTIONAL_SIZE;
}

/* Md Req Id */
#define GLOBEX_MDP3_MD_REQ_ID_FIX  262
#define GLOBEX_MDP3_MD_REQ_ID_SIZE 4

static unsigned
parse_globex_mdp3_md_req_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_req_id, tvb, offset, GLOBEX_MDP3_MD_REQ_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_REQ_ID_SIZE;
}

/* Md Req Id Optional */
#define GLOBEX_MDP3_MD_REQ_ID_OPTIONAL_FIX  262
#define GLOBEX_MDP3_MD_REQ_ID_OPTIONAL_SIZE 4

static unsigned
parse_globex_mdp3_md_req_id_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_req_id_optional, tvb, offset, GLOBEX_MDP3_MD_REQ_ID_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_REQ_ID_OPTIONAL_SIZE;
}

/* Md Req Id Status */
#define GLOBEX_MDP3_MD_REQ_ID_STATUS_FIX  37720
#define GLOBEX_MDP3_MD_REQ_ID_STATUS_SIZE 1

static const value_string globex_mdp3_md_req_id_status_vals[] = {
    { 0, "Full Ack" },
    { 1, "Partial Ack" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_md_req_id_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_req_id_status, tvb, offset, GLOBEX_MDP3_MD_REQ_ID_STATUS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_REQ_ID_STATUS_SIZE;
}

/* Md Req Rej Reason */
#define GLOBEX_MDP3_MD_REQ_REJ_REASON_FIX  281
#define GLOBEX_MDP3_MD_REQ_REJ_REASON_SIZE 1

static const value_string globex_mdp3_md_req_rej_reason_vals[] = {
    { 0, "Unknown Security" },
    { 1, "Unknown Message" },
    { 2, "Unsupported Scope" },
    { 3, "Other" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_md_req_rej_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_req_rej_reason, tvb, offset, GLOBEX_MDP3_MD_REQ_REJ_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_REQ_REJ_REASON_SIZE;
}

/* Md Security Trading Status */
#define GLOBEX_MDP3_MD_SECURITY_TRADING_STATUS_FIX  1682
#define GLOBEX_MDP3_MD_SECURITY_TRADING_STATUS_SIZE 1

static const value_string globex_mdp3_md_security_trading_status_vals[] = {
    { 2, "Trading Halt" },
    { 4, "Close" },
    { 15, "New Price Indication" },
    { 17, "Ready To Trade" },
    { 18, "Not Available For Trading" },
    { 20, "Unknown Or Invalid" },
    { 21, "Pre Open" },
    { 24, "Pre Cross" },
    { 25, "Cross" },
    { 26, "Post Close" },
    { 103, "No Change" },
    { 201, "Private Workup" },
    { 202, "Public Workup" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
globex_mdp3_format_md_security_trading_status(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == UINT8_MAX) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, globex_mdp3_md_security_trading_status_vals, "Unknown"), value);
}

static unsigned
parse_globex_mdp3_md_security_trading_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_security_trading_status, tvb, offset, GLOBEX_MDP3_MD_SECURITY_TRADING_STATUS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_SECURITY_TRADING_STATUS_SIZE;
}

/* Md Stream Id */
#define GLOBEX_MDP3_MD_STREAM_ID_FIX  1500
#define GLOBEX_MDP3_MD_STREAM_ID_SIZE 1

static const value_string globex_mdp3_md_stream_id_vals[] = {
    { 0, "Market Place Assistant" },
    { 1, "Globex" },
    { 2, "Refinitiv" },
    { 3, "Icap" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
globex_mdp3_format_md_stream_id(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == UINT8_MAX) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, globex_mdp3_md_stream_id_vals, "Unknown"), value);
}

static unsigned
parse_globex_mdp3_md_stream_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_stream_id, tvb, offset, GLOBEX_MDP3_MD_STREAM_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_STREAM_ID_SIZE;
}

/* Md Trade Entry */
#define GLOBEX_MDP3_MD_TRADE_ENTRY_FIX  37711
#define GLOBEX_MDP3_MD_TRADE_ENTRY_SIZE 4

static unsigned
parse_globex_mdp3_md_trade_entry(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_trade_entry, tvb, offset, GLOBEX_MDP3_MD_TRADE_ENTRY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_TRADE_ENTRY_SIZE;
}

/* Md Trade Entry Id */
#define GLOBEX_MDP3_MD_TRADE_ENTRY_ID_FIX  37711
#define GLOBEX_MDP3_MD_TRADE_ENTRY_ID_SIZE 4

static unsigned
parse_globex_mdp3_md_trade_entry_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_trade_entry_id, tvb, offset, GLOBEX_MDP3_MD_TRADE_ENTRY_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_TRADE_ENTRY_ID_SIZE;
}

/* Md Trade Entry Optional */
#define GLOBEX_MDP3_MD_TRADE_ENTRY_OPTIONAL_FIX  37711
#define GLOBEX_MDP3_MD_TRADE_ENTRY_OPTIONAL_SIZE 4

static unsigned
parse_globex_mdp3_md_trade_entry_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_trade_entry_optional, tvb, offset, GLOBEX_MDP3_MD_TRADE_ENTRY_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_TRADE_ENTRY_OPTIONAL_SIZE;
}

/* Md Update Action */
#define GLOBEX_MDP3_MD_UPDATE_ACTION_FIX  279
#define GLOBEX_MDP3_MD_UPDATE_ACTION_SIZE 1

static const value_string globex_mdp3_md_update_action_vals[] = {
    { 0, "New" },
    { 1, "Change" },
    { 2, "Delete" },
    { 3, "Delete Thru" },
    { 4, "Delete From" },
    { 5, "Overlay" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_md_update_action(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_md_update_action, tvb, offset, GLOBEX_MDP3_MD_UPDATE_ACTION_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MD_UPDATE_ACTION_SIZE;
}

/* Message Sequence Number */
#define GLOBEX_MDP3_MESSAGE_SEQUENCE_NUMBER_SIZE 4

static unsigned
parse_globex_mdp3_message_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_message_sequence_number, tvb, offset, GLOBEX_MDP3_MESSAGE_SEQUENCE_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MESSAGE_SEQUENCE_NUMBER_SIZE;
}

/* Message Size */
#define GLOBEX_MDP3_MESSAGE_SIZE_SIZE 2

static unsigned
parse_globex_mdp3_message_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_message_size, tvb, offset, GLOBEX_MDP3_MESSAGE_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MESSAGE_SIZE_SIZE;
}

/* Min Cab Price */
#define GLOBEX_MDP3_MIN_CAB_PRICE_FIX  9850
#define GLOBEX_MDP3_MIN_CAB_PRICE_SIZE 8

static unsigned
parse_globex_mdp3_min_cab_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_min_cab_price, tvb, offset, GLOBEX_MDP3_MIN_CAB_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MIN_CAB_PRICE_SIZE;
}

/* Min Cab Price V19 */
#define GLOBEX_MDP3_MIN_CAB_PRICE_V19_FIX  9850
#define GLOBEX_MDP3_MIN_CAB_PRICE_V19_SIZE 8

static unsigned
parse_globex_mdp3_min_cab_price_v19(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_min_cab_price_v19, tvb, offset, GLOBEX_MDP3_MIN_CAB_PRICE_V19_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MIN_CAB_PRICE_V19_SIZE;
}

/* Min Cab Price Ex */
#define GLOBEX_MDP3_MIN_CAB_PRICE_EX_FIX  9850
#define GLOBEX_MDP3_MIN_CAB_PRICE_EX_SIZE 8

static unsigned
parse_globex_mdp3_min_cab_price_ex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_min_cab_price_ex, tvb, offset, GLOBEX_MDP3_MIN_CAB_PRICE_EX_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MIN_CAB_PRICE_EX_SIZE;
}

/* Min Lot Size */
#define GLOBEX_MDP3_MIN_LOT_SIZE_FIX  1231
#define GLOBEX_MDP3_MIN_LOT_SIZE_SIZE 4

static unsigned
parse_globex_mdp3_min_lot_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_min_lot_size, tvb, offset, GLOBEX_MDP3_MIN_LOT_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MIN_LOT_SIZE_SIZE;
}

/* Min Price Increment */
#define GLOBEX_MDP3_MIN_PRICE_INCREMENT_FIX  969
#define GLOBEX_MDP3_MIN_PRICE_INCREMENT_SIZE 8

static unsigned
parse_globex_mdp3_min_price_increment(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_min_price_increment, tvb, offset, GLOBEX_MDP3_MIN_PRICE_INCREMENT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MIN_PRICE_INCREMENT_SIZE;
}

/* Min Price Increment Amount */
#define GLOBEX_MDP3_MIN_PRICE_INCREMENT_AMOUNT_FIX  1146
#define GLOBEX_MDP3_MIN_PRICE_INCREMENT_AMOUNT_SIZE 8

static unsigned
parse_globex_mdp3_min_price_increment_amount(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_min_price_increment_amount, tvb, offset, GLOBEX_MDP3_MIN_PRICE_INCREMENT_AMOUNT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MIN_PRICE_INCREMENT_AMOUNT_SIZE;
}

/* Min Price Increment Amount V19 */
#define GLOBEX_MDP3_MIN_PRICE_INCREMENT_AMOUNT_V19_FIX  1146
#define GLOBEX_MDP3_MIN_PRICE_INCREMENT_AMOUNT_V19_SIZE 8

static unsigned
parse_globex_mdp3_min_price_increment_amount_v19(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_min_price_increment_amount_v19, tvb, offset, GLOBEX_MDP3_MIN_PRICE_INCREMENT_AMOUNT_V19_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MIN_PRICE_INCREMENT_AMOUNT_V19_SIZE;
}

/* Min Price Increment Amount Ex */
#define GLOBEX_MDP3_MIN_PRICE_INCREMENT_AMOUNT_EX_FIX  1146
#define GLOBEX_MDP3_MIN_PRICE_INCREMENT_AMOUNT_EX_SIZE 8

static unsigned
parse_globex_mdp3_min_price_increment_amount_ex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_min_price_increment_amount_ex, tvb, offset, GLOBEX_MDP3_MIN_PRICE_INCREMENT_AMOUNT_EX_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MIN_PRICE_INCREMENT_AMOUNT_EX_SIZE;
}

/* Min Price Increment Ex */
#define GLOBEX_MDP3_MIN_PRICE_INCREMENT_EX_FIX  969
#define GLOBEX_MDP3_MIN_PRICE_INCREMENT_EX_SIZE 8

static unsigned
parse_globex_mdp3_min_price_increment_ex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_min_price_increment_ex, tvb, offset, GLOBEX_MDP3_MIN_PRICE_INCREMENT_EX_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MIN_PRICE_INCREMENT_EX_SIZE;
}

/* Min Price Increment Optional */
#define GLOBEX_MDP3_MIN_PRICE_INCREMENT_OPTIONAL_FIX  969
#define GLOBEX_MDP3_MIN_PRICE_INCREMENT_OPTIONAL_SIZE 8

static unsigned
parse_globex_mdp3_min_price_increment_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_min_price_increment_optional, tvb, offset, GLOBEX_MDP3_MIN_PRICE_INCREMENT_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MIN_PRICE_INCREMENT_OPTIONAL_SIZE;
}

/* Min Price Increment Optional Ex */
#define GLOBEX_MDP3_MIN_PRICE_INCREMENT_OPTIONAL_EX_FIX  969
#define GLOBEX_MDP3_MIN_PRICE_INCREMENT_OPTIONAL_EX_SIZE 8

static unsigned
parse_globex_mdp3_min_price_increment_optional_ex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_min_price_increment_optional_ex, tvb, offset, GLOBEX_MDP3_MIN_PRICE_INCREMENT_OPTIONAL_EX_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MIN_PRICE_INCREMENT_OPTIONAL_EX_SIZE;
}

/* Min Quote Life */
#define GLOBEX_MDP3_MIN_QUOTE_LIFE_FIX  37731
#define GLOBEX_MDP3_MIN_QUOTE_LIFE_SIZE 4

static unsigned
parse_globex_mdp3_min_quote_life(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_min_quote_life, tvb, offset, GLOBEX_MDP3_MIN_QUOTE_LIFE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MIN_QUOTE_LIFE_SIZE;
}

/* Min Trade Vol */
#define GLOBEX_MDP3_MIN_TRADE_VOL_FIX  562
#define GLOBEX_MDP3_MIN_TRADE_VOL_SIZE 4

static unsigned
parse_globex_mdp3_min_trade_vol(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_min_trade_vol, tvb, offset, GLOBEX_MDP3_MIN_TRADE_VOL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MIN_TRADE_VOL_SIZE;
}

/* Money Or Par */
#define GLOBEX_MDP3_MONEY_OR_PAR_FIX  37714
#define GLOBEX_MDP3_MONEY_OR_PAR_SIZE 1

static const value_string globex_mdp3_money_or_par_vals[] = {
    { 1, "Money" },
    { 2, "Par" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
globex_mdp3_format_money_or_par(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == UINT8_MAX) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, globex_mdp3_money_or_par_vals, "Unknown"), value);
}

static unsigned
parse_globex_mdp3_money_or_par(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_money_or_par, tvb, offset, GLOBEX_MDP3_MONEY_OR_PAR_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MONEY_OR_PAR_SIZE;
}

/* Month */
#define GLOBEX_MDP3_MONTH_SIZE 1

static unsigned
parse_globex_mdp3_month(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_month, tvb, offset, GLOBEX_MDP3_MONTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MONTH_SIZE;
}

/* No Chunks */
#define GLOBEX_MDP3_NO_CHUNKS_FIX  37709
#define GLOBEX_MDP3_NO_CHUNKS_SIZE 4

static unsigned
parse_globex_mdp3_no_chunks(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_no_chunks, tvb, offset, GLOBEX_MDP3_NO_CHUNKS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_NO_CHUNKS_SIZE;
}

/* Num In Group */
#define GLOBEX_MDP3_NUM_IN_GROUP_SIZE 1

static unsigned
parse_globex_mdp3_num_in_group(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_num_in_group, tvb, offset, GLOBEX_MDP3_NUM_IN_GROUP_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_NUM_IN_GROUP_SIZE;
}

/* Number Of Orders */
#define GLOBEX_MDP3_NUMBER_OF_ORDERS_FIX  346
#define GLOBEX_MDP3_NUMBER_OF_ORDERS_SIZE 4

static unsigned
parse_globex_mdp3_number_of_orders(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_number_of_orders, tvb, offset, GLOBEX_MDP3_NUMBER_OF_ORDERS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_NUMBER_OF_ORDERS_SIZE;
}

/* Number Of Orders V18 */
#define GLOBEX_MDP3_NUMBER_OF_ORDERS_V18_FIX  346
#define GLOBEX_MDP3_NUMBER_OF_ORDERS_V18_SIZE 4

static unsigned
parse_globex_mdp3_number_of_orders_v18(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_number_of_orders_v18, tvb, offset, GLOBEX_MDP3_NUMBER_OF_ORDERS_V18_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_NUMBER_OF_ORDERS_V18_SIZE;
}

/* Number Of Orders Optional */
#define GLOBEX_MDP3_NUMBER_OF_ORDERS_OPTIONAL_FIX  346
#define GLOBEX_MDP3_NUMBER_OF_ORDERS_OPTIONAL_SIZE 4

static unsigned
parse_globex_mdp3_number_of_orders_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_number_of_orders_optional, tvb, offset, GLOBEX_MDP3_NUMBER_OF_ORDERS_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_NUMBER_OF_ORDERS_OPTIONAL_SIZE;
}

/* Open Close Settl Flag */
#define GLOBEX_MDP3_OPEN_CLOSE_SETTL_FLAG_FIX  286
#define GLOBEX_MDP3_OPEN_CLOSE_SETTL_FLAG_SIZE 1

static const value_string globex_mdp3_open_close_settl_flag_vals[] = {
    { 0, "Daily Open Price" },
    { 5, "Indicative Opening Price" },
    { 100, "Intraday Vwap" },
    { 101, "Repo Average 830 Am" },
    { 102, "Repo Average 10 Am" },
    { 103, "Prev Session Repo Average 10 Am" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
globex_mdp3_format_open_close_settl_flag(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == UINT8_MAX) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, globex_mdp3_open_close_settl_flag_vals, "Unknown"), value);
}

static unsigned
parse_globex_mdp3_open_close_settl_flag(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_open_close_settl_flag, tvb, offset, GLOBEX_MDP3_OPEN_CLOSE_SETTL_FLAG_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_OPEN_CLOSE_SETTL_FLAG_SIZE;
}

/* Open Interest Qty */
#define GLOBEX_MDP3_OPEN_INTEREST_QTY_FIX  5792
#define GLOBEX_MDP3_OPEN_INTEREST_QTY_SIZE 4

static unsigned
parse_globex_mdp3_open_interest_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_open_interest_qty, tvb, offset, GLOBEX_MDP3_OPEN_INTEREST_QTY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_OPEN_INTEREST_QTY_SIZE;
}

/* Order Id */
#define GLOBEX_MDP3_ORDER_ID_FIX  37
#define GLOBEX_MDP3_ORDER_ID_SIZE 8

static unsigned
parse_globex_mdp3_order_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_order_id, tvb, offset, GLOBEX_MDP3_ORDER_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_ORDER_ID_SIZE;
}

/* Order Id Optional */
#define GLOBEX_MDP3_ORDER_ID_OPTIONAL_FIX  37
#define GLOBEX_MDP3_ORDER_ID_OPTIONAL_SIZE 8

static unsigned
parse_globex_mdp3_order_id_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_order_id_optional, tvb, offset, GLOBEX_MDP3_ORDER_ID_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_ORDER_ID_OPTIONAL_SIZE;
}

/* Order Qty */
#define GLOBEX_MDP3_ORDER_QTY_FIX  38
#define GLOBEX_MDP3_ORDER_QTY_SIZE 4

static unsigned
parse_globex_mdp3_order_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_order_qty, tvb, offset, GLOBEX_MDP3_ORDER_QTY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_ORDER_QTY_SIZE;
}

/* Order Update Action */
#define GLOBEX_MDP3_ORDER_UPDATE_ACTION_FIX  37708
#define GLOBEX_MDP3_ORDER_UPDATE_ACTION_SIZE 1

static const value_string globex_mdp3_order_update_action_vals[] = {
    { 0, "New" },
    { 1, "Update" },
    { 2, "Delete" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_order_update_action(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_order_update_action, tvb, offset, GLOBEX_MDP3_ORDER_UPDATE_ACTION_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_ORDER_UPDATE_ACTION_SIZE;
}

/* Original Contract Size */
#define GLOBEX_MDP3_ORIGINAL_CONTRACT_SIZE_FIX  5849
#define GLOBEX_MDP3_ORIGINAL_CONTRACT_SIZE_SIZE 4

static unsigned
parse_globex_mdp3_original_contract_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_original_contract_size, tvb, offset, GLOBEX_MDP3_ORIGINAL_CONTRACT_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_ORIGINAL_CONTRACT_SIZE_SIZE;
}

/* Packet Sequence Number */
#define GLOBEX_MDP3_PACKET_SEQUENCE_NUMBER_SIZE 4

static unsigned
parse_globex_mdp3_packet_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_packet_sequence_number, tvb, offset, GLOBEX_MDP3_PACKET_SEQUENCE_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_PACKET_SEQUENCE_NUMBER_SIZE;
}

/* Padding 1 */
#define GLOBEX_MDP3_PADDING_1_SIZE 1

/* Padding 2 */
#define GLOBEX_MDP3_PADDING_2_SIZE 2

/* Padding 3 */
#define GLOBEX_MDP3_PADDING_3_SIZE 3

/* Padding 4 */
#define GLOBEX_MDP3_PADDING_4_SIZE 4

/* Padding 5 */
#define GLOBEX_MDP3_PADDING_5_SIZE 5

/* Padding 6 */
#define GLOBEX_MDP3_PADDING_6_SIZE 6

/* Padding 7 */
#define GLOBEX_MDP3_PADDING_7_SIZE 7

/* Par Value */
#define GLOBEX_MDP3_PAR_VALUE_FIX  37723
#define GLOBEX_MDP3_PAR_VALUE_SIZE 8

static unsigned
parse_globex_mdp3_par_value(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_par_value, tvb, offset, GLOBEX_MDP3_PAR_VALUE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_PAR_VALUE_SIZE;
}

/* Party Role Clearing Org */
#define GLOBEX_MDP3_PARTY_ROLE_CLEARING_ORG_FIX  9736
#define GLOBEX_MDP3_PARTY_ROLE_CLEARING_ORG_SIZE 5

static unsigned
parse_globex_mdp3_party_role_clearing_org(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_party_role_clearing_org, tvb, offset, GLOBEX_MDP3_PARTY_ROLE_CLEARING_ORG_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_PARTY_ROLE_CLEARING_ORG_SIZE;
}

/* Price Display Format */
#define GLOBEX_MDP3_PRICE_DISPLAY_FORMAT_FIX  9800
#define GLOBEX_MDP3_PRICE_DISPLAY_FORMAT_SIZE 1

static unsigned
parse_globex_mdp3_price_display_format(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_price_display_format, tvb, offset, GLOBEX_MDP3_PRICE_DISPLAY_FORMAT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_PRICE_DISPLAY_FORMAT_SIZE;
}

/* Price Precision */
#define GLOBEX_MDP3_PRICE_PRECISION_FIX  2349
#define GLOBEX_MDP3_PRICE_PRECISION_SIZE 1

static unsigned
parse_globex_mdp3_price_precision(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_price_precision, tvb, offset, GLOBEX_MDP3_PRICE_PRECISION_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_PRICE_PRECISION_SIZE;
}

/* Price Quote Currency */
#define GLOBEX_MDP3_PRICE_QUOTE_CURRENCY_FIX  1524
#define GLOBEX_MDP3_PRICE_QUOTE_CURRENCY_SIZE 3

static unsigned
parse_globex_mdp3_price_quote_currency(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_price_quote_currency, tvb, offset, GLOBEX_MDP3_PRICE_QUOTE_CURRENCY_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_PRICE_QUOTE_CURRENCY_SIZE;
}

/* Price Quote Method */
#define GLOBEX_MDP3_PRICE_QUOTE_METHOD_FIX  1196
#define GLOBEX_MDP3_PRICE_QUOTE_METHOD_SIZE 5

static unsigned
parse_globex_mdp3_price_quote_method(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_price_quote_method, tvb, offset, GLOBEX_MDP3_PRICE_QUOTE_METHOD_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_PRICE_QUOTE_METHOD_SIZE;
}

/* Price Ratio */
#define GLOBEX_MDP3_PRICE_RATIO_FIX  5770
#define GLOBEX_MDP3_PRICE_RATIO_SIZE 8

static unsigned
parse_globex_mdp3_price_ratio(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_price_ratio, tvb, offset, GLOBEX_MDP3_PRICE_RATIO_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_PRICE_RATIO_SIZE;
}

/* Price Ratio V19 */
#define GLOBEX_MDP3_PRICE_RATIO_V19_FIX  5770
#define GLOBEX_MDP3_PRICE_RATIO_V19_SIZE 8

static unsigned
parse_globex_mdp3_price_ratio_v19(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_price_ratio_v19, tvb, offset, GLOBEX_MDP3_PRICE_RATIO_V19_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_PRICE_RATIO_V19_SIZE;
}

/* Price Ratio Ex */
#define GLOBEX_MDP3_PRICE_RATIO_EX_FIX  5770
#define GLOBEX_MDP3_PRICE_RATIO_EX_SIZE 8

static unsigned
parse_globex_mdp3_price_ratio_ex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_price_ratio_ex, tvb, offset, GLOBEX_MDP3_PRICE_RATIO_EX_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_PRICE_RATIO_EX_SIZE;
}

/* Put Or Call */
#define GLOBEX_MDP3_PUT_OR_CALL_FIX  201
#define GLOBEX_MDP3_PUT_OR_CALL_SIZE 1

static const value_string globex_mdp3_put_or_call_vals[] = {
    { 0, "Put" },
    { 1, "Call" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_put_or_call(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_put_or_call, tvb, offset, GLOBEX_MDP3_PUT_OR_CALL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_PUT_OR_CALL_SIZE;
}

/* Quote Req Id */
#define GLOBEX_MDP3_QUOTE_REQ_ID_FIX  131
#define GLOBEX_MDP3_QUOTE_REQ_ID_SIZE 23

static unsigned
parse_globex_mdp3_quote_req_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_quote_req_id, tvb, offset, GLOBEX_MDP3_QUOTE_REQ_ID_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_QUOTE_REQ_ID_SIZE;
}

/* Quote Type */
#define GLOBEX_MDP3_QUOTE_TYPE_FIX  537
#define GLOBEX_MDP3_QUOTE_TYPE_SIZE 1

static unsigned
parse_globex_mdp3_quote_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_quote_type, tvb, offset, GLOBEX_MDP3_QUOTE_TYPE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_QUOTE_TYPE_SIZE;
}

/* Rate Source */
#define GLOBEX_MDP3_RATE_SOURCE_FIX  1446
#define GLOBEX_MDP3_RATE_SOURCE_SIZE 12

static unsigned
parse_globex_mdp3_rate_source(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_rate_source, tvb, offset, GLOBEX_MDP3_RATE_SOURCE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_RATE_SOURCE_SIZE;
}

/* Reason */
#define GLOBEX_MDP3_REASON_FIX  39011
#define GLOBEX_MDP3_REASON_SIZE 48

static unsigned
parse_globex_mdp3_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_reason, tvb, offset, GLOBEX_MDP3_REASON_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_REASON_SIZE;
}

/* Reference Id */
#define GLOBEX_MDP3_REFERENCE_ID_FIX  9633
#define GLOBEX_MDP3_REFERENCE_ID_SIZE 1

static unsigned
parse_globex_mdp3_reference_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_reference_id, tvb, offset, GLOBEX_MDP3_REFERENCE_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_REFERENCE_ID_SIZE;
}

/* Related Instrument Guid */
#define GLOBEX_MDP3_RELATED_INSTRUMENT_GUID_FIX  37724
#define GLOBEX_MDP3_RELATED_INSTRUMENT_GUID_SIZE 8

static unsigned
parse_globex_mdp3_related_instrument_guid(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_related_instrument_guid, tvb, offset, GLOBEX_MDP3_RELATED_INSTRUMENT_GUID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_RELATED_INSTRUMENT_GUID_SIZE;
}

/* Related Security Id */
#define GLOBEX_MDP3_RELATED_SECURITY_ID_FIX  1650
#define GLOBEX_MDP3_RELATED_SECURITY_ID_SIZE 4

static unsigned
parse_globex_mdp3_related_security_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_related_security_id, tvb, offset, GLOBEX_MDP3_RELATED_SECURITY_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_RELATED_SECURITY_ID_SIZE;
}

/* Related Symbol */
#define GLOBEX_MDP3_RELATED_SYMBOL_FIX  1649
#define GLOBEX_MDP3_RELATED_SYMBOL_SIZE 20

static unsigned
parse_globex_mdp3_related_symbol(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_related_symbol, tvb, offset, GLOBEX_MDP3_RELATED_SYMBOL_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_RELATED_SYMBOL_SIZE;
}

/* Repo Sub Type */
#define GLOBEX_MDP3_REPO_SUB_TYPE_FIX  762
#define GLOBEX_MDP3_REPO_SUB_TYPE_SIZE 1

static const value_string globex_mdp3_repo_sub_type_vals[] = {
    { 0, "Special" },
    { 1, "Gc" },
    { 2, "Gc For Dbv" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_repo_sub_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_repo_sub_type, tvb, offset, GLOBEX_MDP3_REPO_SUB_TYPE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_REPO_SUB_TYPE_SIZE;
}

/* Request Timestamp */
#define GLOBEX_MDP3_REQUEST_TIMESTAMP_FIX  39002
#define GLOBEX_MDP3_REQUEST_TIMESTAMP_SIZE 8

static unsigned
parse_globex_mdp3_request_timestamp(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_request_timestamp, tvb, offset, GLOBEX_MDP3_REQUEST_TIMESTAMP_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_REQUEST_TIMESTAMP_SIZE;
}

/* Risk Set */
#define GLOBEX_MDP3_RISK_SET_FIX  37721
#define GLOBEX_MDP3_RISK_SET_SIZE 6

static unsigned
parse_globex_mdp3_risk_set(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_risk_set, tvb, offset, GLOBEX_MDP3_RISK_SET_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_RISK_SET_SIZE;
}

/* Rpt Seq */
#define GLOBEX_MDP3_RPT_SEQ_FIX  83
#define GLOBEX_MDP3_RPT_SEQ_SIZE 4

static unsigned
parse_globex_mdp3_rpt_seq(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_rpt_seq, tvb, offset, GLOBEX_MDP3_RPT_SEQ_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_RPT_SEQ_SIZE;
}

/* Schema Id values the dispatch switches on */
#define GLOBEX_MDP3_SCHEMA_ID_MKTDATA        1
#define GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT 2

/* Schema Id */
#define GLOBEX_MDP3_SCHEMA_ID_SIZE 2

static const value_string globex_mdp3_schema_id_vals[] = {
    { GLOBEX_MDP3_SCHEMA_ID_MKTDATA, "Mktdata" },
    { GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT, "Mdpsessionmgmt" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_schema_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_schema_id, tvb, offset, GLOBEX_MDP3_SCHEMA_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_SCHEMA_ID_SIZE;
}

/* Secret Key Secure Id Expiration */
#define GLOBEX_MDP3_SECRET_KEY_SECURE_ID_EXPIRATION_FIX  39022
#define GLOBEX_MDP3_SECRET_KEY_SECURE_ID_EXPIRATION_SIZE 2

static unsigned
parse_globex_mdp3_secret_key_secure_id_expiration(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_secret_key_secure_id_expiration, tvb, offset, GLOBEX_MDP3_SECRET_KEY_SECURE_ID_EXPIRATION_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_SECRET_KEY_SECURE_ID_EXPIRATION_SIZE;
}

/* Security Alt Id */
#define GLOBEX_MDP3_SECURITY_ALT_ID_FIX  455
#define GLOBEX_MDP3_SECURITY_ALT_ID_SIZE 12

static unsigned
parse_globex_mdp3_security_alt_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_security_alt_id, tvb, offset, GLOBEX_MDP3_SECURITY_ALT_ID_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_SECURITY_ALT_ID_SIZE;
}

/* Security Alt Id Source */
#define GLOBEX_MDP3_SECURITY_ALT_ID_SOURCE_FIX  456
#define GLOBEX_MDP3_SECURITY_ALT_ID_SOURCE_SIZE 1

static const value_string globex_mdp3_security_alt_id_source_vals[] = {
    { 1, "Cusip" },
    { 4, "Isin" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
globex_mdp3_format_security_alt_id_source(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == UINT8_MAX) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, globex_mdp3_security_alt_id_source_vals, "Unknown"), value);
}

static unsigned
parse_globex_mdp3_security_alt_id_source(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_security_alt_id_source, tvb, offset, GLOBEX_MDP3_SECURITY_ALT_ID_SOURCE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_SECURITY_ALT_ID_SOURCE_SIZE;
}

/* Security Exchange */
#define GLOBEX_MDP3_SECURITY_EXCHANGE_FIX  207
#define GLOBEX_MDP3_SECURITY_EXCHANGE_SIZE 4

static unsigned
parse_globex_mdp3_security_exchange(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_security_exchange, tvb, offset, GLOBEX_MDP3_SECURITY_EXCHANGE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_SECURITY_EXCHANGE_SIZE;
}

/* Security Group */
#define GLOBEX_MDP3_SECURITY_GROUP_FIX  1151
#define GLOBEX_MDP3_SECURITY_GROUP_SIZE 6

static unsigned
parse_globex_mdp3_security_group(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_security_group, tvb, offset, GLOBEX_MDP3_SECURITY_GROUP_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_SECURITY_GROUP_SIZE;
}

/* Security Id */
#define GLOBEX_MDP3_SECURITY_ID_FIX  48
#define GLOBEX_MDP3_SECURITY_ID_SIZE 4

static unsigned
parse_globex_mdp3_security_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_security_id, tvb, offset, GLOBEX_MDP3_SECURITY_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_SECURITY_ID_SIZE;
}

/* Security Id Optional */
#define GLOBEX_MDP3_SECURITY_ID_OPTIONAL_FIX  48
#define GLOBEX_MDP3_SECURITY_ID_OPTIONAL_SIZE 4

static unsigned
parse_globex_mdp3_security_id_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_security_id_optional, tvb, offset, GLOBEX_MDP3_SECURITY_ID_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_SECURITY_ID_OPTIONAL_SIZE;
}

/* Security Sub Type */
#define GLOBEX_MDP3_SECURITY_SUB_TYPE_FIX  762
#define GLOBEX_MDP3_SECURITY_SUB_TYPE_SIZE 5

static unsigned
parse_globex_mdp3_security_sub_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_security_sub_type, tvb, offset, GLOBEX_MDP3_SECURITY_SUB_TYPE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_SECURITY_SUB_TYPE_SIZE;
}

/* Security Trading Event */
#define GLOBEX_MDP3_SECURITY_TRADING_EVENT_FIX  1174
#define GLOBEX_MDP3_SECURITY_TRADING_EVENT_SIZE 1

static const value_string globex_mdp3_security_trading_event_vals[] = {
    { 0, "No Event" },
    { 1, "No Cancel" },
    { 4, "Reset Statistics" },
    { 5, "Implied Matching On" },
    { 6, "Implied Matching Off" },
    { 7, "End Of Workup" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_security_trading_event(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_security_trading_event, tvb, offset, GLOBEX_MDP3_SECURITY_TRADING_EVENT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_SECURITY_TRADING_EVENT_SIZE;
}

/* Security Trading Status */
#define GLOBEX_MDP3_SECURITY_TRADING_STATUS_FIX  326
#define GLOBEX_MDP3_SECURITY_TRADING_STATUS_SIZE 1

static const value_string globex_mdp3_security_trading_status_vals[] = {
    { 2, "Trading Halt" },
    { 4, "Close" },
    { 15, "New Price Indication" },
    { 17, "Ready To Trade" },
    { 18, "Not Available For Trading" },
    { 20, "Unknownor Invalid" },
    { 21, "Pre Open" },
    { 24, "Pre Cross" },
    { 25, "Cross" },
    { 26, "Post Close" },
    { 103, "No Change" },
    { 201, "Private Workup" },
    { 202, "Public Workup" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
globex_mdp3_format_security_trading_status(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == UINT8_MAX) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, globex_mdp3_security_trading_status_vals, "Unknown"), value);
}

static unsigned
parse_globex_mdp3_security_trading_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_security_trading_status, tvb, offset, GLOBEX_MDP3_SECURITY_TRADING_STATUS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_SECURITY_TRADING_STATUS_SIZE;
}

/* Security Type */
#define GLOBEX_MDP3_SECURITY_TYPE_FIX  167
#define GLOBEX_MDP3_SECURITY_TYPE_SIZE 6

static unsigned
parse_globex_mdp3_security_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_security_type, tvb, offset, GLOBEX_MDP3_SECURITY_TYPE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_SECURITY_TYPE_SIZE;
}

/* Security Update Action */
#define GLOBEX_MDP3_SECURITY_UPDATE_ACTION_FIX  980
#define GLOBEX_MDP3_SECURITY_UPDATE_ACTION_SIZE 1

static const value_string globex_mdp3_security_update_action_vals[] = {
    { 'A', "Add" },
    { 'D', "Delete" },
    { 'M', "Modify" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_security_update_action(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_security_update_action, tvb, offset, GLOBEX_MDP3_SECURITY_UPDATE_ACTION_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_SECURITY_UPDATE_ACTION_SIZE;
}

/* Sending Time */
#define GLOBEX_MDP3_SENDING_TIME_SIZE 8

static unsigned
parse_globex_mdp3_sending_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_sending_time, tvb, offset, GLOBEX_MDP3_SENDING_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_SENDING_TIME_SIZE;
}

/* Session */
#define GLOBEX_MDP3_SESSION_FIX  39006
#define GLOBEX_MDP3_SESSION_SIZE 5

static unsigned
parse_globex_mdp3_session(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_session, tvb, offset, GLOBEX_MDP3_SESSION_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_SESSION_SIZE;
}

/* Session Text */
#define GLOBEX_MDP3_SESSION_TEXT_FIX  58
#define GLOBEX_MDP3_SESSION_TEXT_SIZE 100

static unsigned
parse_globex_mdp3_session_text(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_session_text, tvb, offset, GLOBEX_MDP3_SESSION_TEXT_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_SESSION_TEXT_SIZE;
}

/* Settl Currency */
#define GLOBEX_MDP3_SETTL_CURRENCY_FIX  120
#define GLOBEX_MDP3_SETTL_CURRENCY_SIZE 3

static unsigned
parse_globex_mdp3_settl_currency(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_settl_currency, tvb, offset, GLOBEX_MDP3_SETTL_CURRENCY_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_SETTL_CURRENCY_SIZE;
}

/* Settl Date */
#define GLOBEX_MDP3_SETTL_DATE_FIX  64
#define GLOBEX_MDP3_SETTL_DATE_SIZE 2

static unsigned
parse_globex_mdp3_settl_date(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    uint64_t value = tvb_get_letohs(tvb, offset);

    if (value == UINT16_MAX) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_globex_mdp3_settl_date, tvb, offset, GLOBEX_MDP3_SETTL_DATE_SIZE, &empty, "%s", "No Value");

        return offset + GLOBEX_MDP3_SETTL_DATE_SIZE;
    }

    nstime_t date = { .secs = (time_t)value * 86400, .nsecs = 0 };

    proto_tree_add_time(tree, hf_globex_mdp3_settl_date, tvb, offset, GLOBEX_MDP3_SETTL_DATE_SIZE, &date);

    return offset + GLOBEX_MDP3_SETTL_DATE_SIZE;
}

/* Settl Type */
#define GLOBEX_MDP3_SETTL_TYPE_FIX  63
#define GLOBEX_MDP3_SETTL_TYPE_SIZE 3

static unsigned
parse_globex_mdp3_settl_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_settl_type, tvb, offset, GLOBEX_MDP3_SETTL_TYPE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_SETTL_TYPE_SIZE;
}

/* Settlement Locale */
#define GLOBEX_MDP3_SETTLEMENT_LOCALE_FIX  37734
#define GLOBEX_MDP3_SETTLEMENT_LOCALE_SIZE 8

static unsigned
parse_globex_mdp3_settlement_locale(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_settlement_locale, tvb, offset, GLOBEX_MDP3_SETTLEMENT_LOCALE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_SETTLEMENT_LOCALE_SIZE;
}

/* Side */
#define GLOBEX_MDP3_SIDE_FIX  54
#define GLOBEX_MDP3_SIDE_SIZE 1

static const value_string globex_mdp3_side_vals[] = {
    { 1, "Buy" },
    { 2, "Sell" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_side(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_side, tvb, offset, GLOBEX_MDP3_SIDE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_SIDE_SIZE;
}

/* Side V19 */
#define GLOBEX_MDP3_SIDE_V19_FIX  54
#define GLOBEX_MDP3_SIDE_V19_SIZE 1

static unsigned
parse_globex_mdp3_side_v19(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_side_v19, tvb, offset, GLOBEX_MDP3_SIDE_V19_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_SIDE_V19_SIZE;
}

/* Side Optional */
#define GLOBEX_MDP3_SIDE_OPTIONAL_FIX  54
#define GLOBEX_MDP3_SIDE_OPTIONAL_SIZE 1

static unsigned
parse_globex_mdp3_side_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_side_optional, tvb, offset, GLOBEX_MDP3_SIDE_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_SIDE_OPTIONAL_SIZE;
}

/* Start Date */
#define GLOBEX_MDP3_START_DATE_FIX  916
#define GLOBEX_MDP3_START_DATE_SIZE 2

static unsigned
parse_globex_mdp3_start_date(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    uint64_t value = tvb_get_letohs(tvb, offset);

    if (value == UINT16_MAX) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_globex_mdp3_start_date, tvb, offset, GLOBEX_MDP3_START_DATE_SIZE, &empty, "%s", "No Value");

        return offset + GLOBEX_MDP3_START_DATE_SIZE;
    }

    nstime_t date = { .secs = (time_t)value * 86400, .nsecs = 0 };

    proto_tree_add_time(tree, hf_globex_mdp3_start_date, tvb, offset, GLOBEX_MDP3_START_DATE_SIZE, &date);

    return offset + GLOBEX_MDP3_START_DATE_SIZE;
}

/* Strike Currency */
#define GLOBEX_MDP3_STRIKE_CURRENCY_FIX  947
#define GLOBEX_MDP3_STRIKE_CURRENCY_SIZE 3

static unsigned
parse_globex_mdp3_strike_currency(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_strike_currency, tvb, offset, GLOBEX_MDP3_STRIKE_CURRENCY_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_STRIKE_CURRENCY_SIZE;
}

/* Strike Price */
#define GLOBEX_MDP3_STRIKE_PRICE_FIX  202
#define GLOBEX_MDP3_STRIKE_PRICE_SIZE 8

static unsigned
parse_globex_mdp3_strike_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_strike_price, tvb, offset, GLOBEX_MDP3_STRIKE_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_STRIKE_PRICE_SIZE;
}

/* Strike Price V19 */
#define GLOBEX_MDP3_STRIKE_PRICE_V19_FIX  202
#define GLOBEX_MDP3_STRIKE_PRICE_V19_SIZE 8

static unsigned
parse_globex_mdp3_strike_price_v19(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_strike_price_v19, tvb, offset, GLOBEX_MDP3_STRIKE_PRICE_V19_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_STRIKE_PRICE_V19_SIZE;
}

/* Strike Price Ex */
#define GLOBEX_MDP3_STRIKE_PRICE_EX_FIX  202
#define GLOBEX_MDP3_STRIKE_PRICE_EX_SIZE 8

static unsigned
parse_globex_mdp3_strike_price_ex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_strike_price_ex, tvb, offset, GLOBEX_MDP3_STRIKE_PRICE_EX_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_STRIKE_PRICE_EX_SIZE;
}

/* Sub Fraction */
#define GLOBEX_MDP3_SUB_FRACTION_FIX  37703
#define GLOBEX_MDP3_SUB_FRACTION_SIZE 1

static unsigned
parse_globex_mdp3_sub_fraction(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_sub_fraction, tvb, offset, GLOBEX_MDP3_SUB_FRACTION_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_SUB_FRACTION_SIZE;
}

/* Subscription Req Type */
#define GLOBEX_MDP3_SUBSCRIPTION_REQ_TYPE_FIX  263
#define GLOBEX_MDP3_SUBSCRIPTION_REQ_TYPE_SIZE 1

static const value_string globex_mdp3_subscription_req_type_vals[] = {
    { 0, "Snapshot" },
    { 1, "Snapshot And Updates" },
    { 2, "Unsubscribe" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_subscription_req_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_subscription_req_type, tvb, offset, GLOBEX_MDP3_SUBSCRIPTION_REQ_TYPE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_SUBSCRIPTION_REQ_TYPE_SIZE;
}

/* Symbol */
#define GLOBEX_MDP3_SYMBOL_FIX  55
#define GLOBEX_MDP3_SYMBOL_SIZE 20

static unsigned
parse_globex_mdp3_symbol(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_symbol, tvb, offset, GLOBEX_MDP3_SYMBOL_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_SYMBOL_SIZE;
}

/* Tcp Sending Time */
#define GLOBEX_MDP3_TCP_SENDING_TIME_SIZE 8

static unsigned
parse_globex_mdp3_tcp_sending_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_tcp_sending_time, tvb, offset, GLOBEX_MDP3_TCP_SENDING_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_TCP_SENDING_TIME_SIZE;
}

/* Template Id values the dispatch switches on */
#define GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET                                      4
#define GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT                                    12
#define GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN                                        15
#define GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT                                       16
#define GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS                                    30
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME                      37
#define GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST                                      39
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK                        46
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK                  47
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY               48
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS            49
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING              50
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS          51
#define GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH                              52
#define GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK                   53
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE                    54
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION                    55
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD                    56
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME              57
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO                      58
#define GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS                        59
#define GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP                             60
#define GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP                          61
#define GLOBEX_MDP3_TEMPLATE_ID_COLLATERAL_MARKET_VALUE                            62
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FX                        63
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LONG_QTY               64
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LONG_QTY      65
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME_LONG_QTY             66
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LONG_QTY 67
#define GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP_LONG_QTY                 68
#define GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LONG_QTY                     69
#define GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATE                                          200
#define GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT                                 201
#define GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE                               202
#define GLOBEX_MDP3_TEMPLATE_ID_TERMINATE                                          203
#define GLOBEX_MDP3_TEMPLATE_ID_MARKET_DATA_REQUEST                                205
#define GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK                                        206
#define GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT                                     207
#define GLOBEX_MDP3_TEMPLATE_ID_SECURITY_LIST_REQUEST                              208
#define GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_REQUEST                            209
#define GLOBEX_MDP3_TEMPLATE_ID_SUBSCRIBER_HEARTBEAT                               210
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY             27
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY             29
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY                 32
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY     33
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY       34
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY   35
#define GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY                       38
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY             41
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY        42
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK_LEGACY           43
#define GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK_LEGACY            44
#define GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE                       36

/* Template Id */
#define GLOBEX_MDP3_TEMPLATE_ID_SIZE 2

static const value_string globex_mdp3_template_id_vals[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK, "Md Incremental Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY, "Md Incremental Refresh Trade Summary" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK, "Snapshot Full Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD, "Md Instrument Definition Spread" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME, "Md Instrument Definition Fixed Income" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO, "Md Instrument Definition Repo" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS, "Snapshot Refresh Top Orders" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP, "Security Status Workup" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP, "Snapshot Full Refresh Tcp" },
    { GLOBEX_MDP3_TEMPLATE_ID_COLLATERAL_MARKET_VALUE, "Collateral Market Value" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FX, "Md Instrument Definition Fx" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LONG_QTY, "Md Incremental Refresh Book Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LONG_QTY, "Md Incremental Refresh Trade Summary Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME_LONG_QTY, "Md Incremental Refresh Volume Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LONG_QTY, "Md Incremental Refresh Session Statistics Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP_LONG_QTY, "Snapshot Full Refresh Tcp Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LONG_QTY, "Snapshot Full Refresh Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATE, "Negotiate" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT, "Negotiation Reject" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE, "Negotiation Response" },
    { GLOBEX_MDP3_TEMPLATE_ID_TERMINATE, "Terminate" },
    { GLOBEX_MDP3_TEMPLATE_ID_MARKET_DATA_REQUEST, "Market Data Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK, "Request Ack" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT, "Request Reject" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_LIST_REQUEST, "Security List Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_REQUEST, "Security Status Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_SUBSCRIBER_HEARTBEAT, "Subscriber Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY, "Md Instrument Definition Future Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY, "Md Instrument Definition Spread Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY, "Md Incremental Refresh Book Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY, "Md Incremental Refresh Daily Statistics Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY, "Md Incremental Refresh Limits Banding Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY, "Md Incremental Refresh Session Statistics Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY, "Snapshot Full Refresh Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY, "Md Instrument Definition Option Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY, "Md Incremental Refresh Trade Summary Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK_LEGACY, "Md Incremental Refresh Order Book Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK_LEGACY, "Snapshot Full Refresh Order Book Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE, "Md Incremental Refresh Trade" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_template_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_template_id, tvb, offset, GLOBEX_MDP3_TEMPLATE_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_TEMPLATE_ID_SIZE;
}

/* Term Code */
#define GLOBEX_MDP3_TERM_CODE_FIX  37716
#define GLOBEX_MDP3_TERM_CODE_SIZE 20

static unsigned
parse_globex_mdp3_term_code(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_term_code, tvb, offset, GLOBEX_MDP3_TERM_CODE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_TERM_CODE_SIZE;
}

/* Termination Type */
#define GLOBEX_MDP3_TERMINATION_TYPE_FIX  788
#define GLOBEX_MDP3_TERMINATION_TYPE_SIZE 8

static unsigned
parse_globex_mdp3_termination_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_termination_type, tvb, offset, GLOBEX_MDP3_TERMINATION_TYPE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_TERMINATION_TYPE_SIZE;
}

/* Text */
#define GLOBEX_MDP3_TEXT_FIX  58
#define GLOBEX_MDP3_TEXT_SIZE 180

static unsigned
parse_globex_mdp3_text(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_text, tvb, offset, GLOBEX_MDP3_TEXT_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_TEXT_SIZE;
}

/* Tick Rule */
#define GLOBEX_MDP3_TICK_RULE_FIX  6350
#define GLOBEX_MDP3_TICK_RULE_SIZE 1

static unsigned
parse_globex_mdp3_tick_rule(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_tick_rule, tvb, offset, GLOBEX_MDP3_TICK_RULE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_TICK_RULE_SIZE;
}

/* Tot Num Reports */
#define GLOBEX_MDP3_TOT_NUM_REPORTS_FIX  911
#define GLOBEX_MDP3_TOT_NUM_REPORTS_SIZE 4

static unsigned
parse_globex_mdp3_tot_num_reports(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_tot_num_reports, tvb, offset, GLOBEX_MDP3_TOT_NUM_REPORTS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_TOT_NUM_REPORTS_SIZE;
}

/* Tot Num Reports Optional */
#define GLOBEX_MDP3_TOT_NUM_REPORTS_OPTIONAL_FIX  911
#define GLOBEX_MDP3_TOT_NUM_REPORTS_OPTIONAL_SIZE 4

static unsigned
parse_globex_mdp3_tot_num_reports_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_tot_num_reports_optional, tvb, offset, GLOBEX_MDP3_TOT_NUM_REPORTS_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_TOT_NUM_REPORTS_OPTIONAL_SIZE;
}

/* Trade Date */
#define GLOBEX_MDP3_TRADE_DATE_FIX  75
#define GLOBEX_MDP3_TRADE_DATE_SIZE 2

static unsigned
parse_globex_mdp3_trade_date(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    uint64_t value = tvb_get_letohs(tvb, offset);

    if (value == UINT16_MAX) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_globex_mdp3_trade_date, tvb, offset, GLOBEX_MDP3_TRADE_DATE_SIZE, &empty, "%s", "No Value");

        return offset + GLOBEX_MDP3_TRADE_DATE_SIZE;
    }

    nstime_t date = { .secs = (time_t)value * 86400, .nsecs = 0 };

    proto_tree_add_time(tree, hf_globex_mdp3_trade_date, tvb, offset, GLOBEX_MDP3_TRADE_DATE_SIZE, &date);

    return offset + GLOBEX_MDP3_TRADE_DATE_SIZE;
}

/* Trade Id */
#define GLOBEX_MDP3_TRADE_ID_FIX  1003
#define GLOBEX_MDP3_TRADE_ID_SIZE 4

static unsigned
parse_globex_mdp3_trade_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_trade_id, tvb, offset, GLOBEX_MDP3_TRADE_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_TRADE_ID_SIZE;
}

/* Trade Link Id */
#define GLOBEX_MDP3_TRADE_LINK_ID_FIX  820
#define GLOBEX_MDP3_TRADE_LINK_ID_SIZE 4

static unsigned
parse_globex_mdp3_trade_link_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_trade_link_id, tvb, offset, GLOBEX_MDP3_TRADE_LINK_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_TRADE_LINK_ID_SIZE;
}

/* Tradeable Size */
#define GLOBEX_MDP3_TRADEABLE_SIZE_FIX  37719
#define GLOBEX_MDP3_TRADEABLE_SIZE_SIZE 4

static unsigned
parse_globex_mdp3_tradeable_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_tradeable_size, tvb, offset, GLOBEX_MDP3_TRADEABLE_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_TRADEABLE_SIZE_SIZE;
}

/* Trading Reference Date */
#define GLOBEX_MDP3_TRADING_REFERENCE_DATE_FIX  5796
#define GLOBEX_MDP3_TRADING_REFERENCE_DATE_SIZE 2

static unsigned
parse_globex_mdp3_trading_reference_date(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    uint64_t value = tvb_get_letohs(tvb, offset);

    if (value == UINT16_MAX) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_globex_mdp3_trading_reference_date, tvb, offset, GLOBEX_MDP3_TRADING_REFERENCE_DATE_SIZE, &empty, "%s", "No Value");

        return offset + GLOBEX_MDP3_TRADING_REFERENCE_DATE_SIZE;
    }

    nstime_t date = { .secs = (time_t)value * 86400, .nsecs = 0 };

    proto_tree_add_time(tree, hf_globex_mdp3_trading_reference_date, tvb, offset, GLOBEX_MDP3_TRADING_REFERENCE_DATE_SIZE, &date);

    return offset + GLOBEX_MDP3_TRADING_REFERENCE_DATE_SIZE;
}

/* Trading Reference Price */
#define GLOBEX_MDP3_TRADING_REFERENCE_PRICE_FIX  1150
#define GLOBEX_MDP3_TRADING_REFERENCE_PRICE_SIZE 8

static unsigned
parse_globex_mdp3_trading_reference_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_trading_reference_price, tvb, offset, GLOBEX_MDP3_TRADING_REFERENCE_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_TRADING_REFERENCE_PRICE_SIZE;
}

/* Trading Reference Price V19 */
#define GLOBEX_MDP3_TRADING_REFERENCE_PRICE_V19_FIX  1150
#define GLOBEX_MDP3_TRADING_REFERENCE_PRICE_V19_SIZE 8

static unsigned
parse_globex_mdp3_trading_reference_price_v19(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_trading_reference_price_v19, tvb, offset, GLOBEX_MDP3_TRADING_REFERENCE_PRICE_V19_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_TRADING_REFERENCE_PRICE_V19_SIZE;
}

/* Trading Reference Price Ex */
#define GLOBEX_MDP3_TRADING_REFERENCE_PRICE_EX_FIX  1150
#define GLOBEX_MDP3_TRADING_REFERENCE_PRICE_EX_SIZE 8

static unsigned
parse_globex_mdp3_trading_reference_price_ex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_trading_reference_price_ex, tvb, offset, GLOBEX_MDP3_TRADING_REFERENCE_PRICE_EX_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_TRADING_REFERENCE_PRICE_EX_SIZE;
}

/* Transact Time */
#define GLOBEX_MDP3_TRANSACT_TIME_FIX  60
#define GLOBEX_MDP3_TRANSACT_TIME_SIZE 8

static unsigned
parse_globex_mdp3_transact_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_transact_time, tvb, offset, GLOBEX_MDP3_TRANSACT_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_TRANSACT_TIME_SIZE;
}

/* Underlying Country Of Issue */
#define GLOBEX_MDP3_UNDERLYING_COUNTRY_OF_ISSUE_FIX  592
#define GLOBEX_MDP3_UNDERLYING_COUNTRY_OF_ISSUE_SIZE 2

static unsigned
parse_globex_mdp3_underlying_country_of_issue(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_underlying_country_of_issue, tvb, offset, GLOBEX_MDP3_UNDERLYING_COUNTRY_OF_ISSUE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_UNDERLYING_COUNTRY_OF_ISSUE_SIZE;
}

/* Underlying Financial Instrument Full Name */
#define GLOBEX_MDP3_UNDERLYING_FINANCIAL_INSTRUMENT_FULL_NAME_FIX  2720
#define GLOBEX_MDP3_UNDERLYING_FINANCIAL_INSTRUMENT_FULL_NAME_SIZE 35

static unsigned
parse_globex_mdp3_underlying_financial_instrument_full_name(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_underlying_financial_instrument_full_name, tvb, offset, GLOBEX_MDP3_UNDERLYING_FINANCIAL_INSTRUMENT_FULL_NAME_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_UNDERLYING_FINANCIAL_INSTRUMENT_FULL_NAME_SIZE;
}

/* Underlying Instrument Guid */
#define GLOBEX_MDP3_UNDERLYING_INSTRUMENT_GUID_FIX  37519
#define GLOBEX_MDP3_UNDERLYING_INSTRUMENT_GUID_SIZE 8

static unsigned
parse_globex_mdp3_underlying_instrument_guid(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_underlying_instrument_guid, tvb, offset, GLOBEX_MDP3_UNDERLYING_INSTRUMENT_GUID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_UNDERLYING_INSTRUMENT_GUID_SIZE;
}

/* Underlying Instrument Guid Optional */
#define GLOBEX_MDP3_UNDERLYING_INSTRUMENT_GUID_OPTIONAL_FIX  37519
#define GLOBEX_MDP3_UNDERLYING_INSTRUMENT_GUID_OPTIONAL_SIZE 8

static unsigned
parse_globex_mdp3_underlying_instrument_guid_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_underlying_instrument_guid_optional, tvb, offset, GLOBEX_MDP3_UNDERLYING_INSTRUMENT_GUID_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_UNDERLYING_INSTRUMENT_GUID_OPTIONAL_SIZE;
}

/* Underlying Issuer */
#define GLOBEX_MDP3_UNDERLYING_ISSUER_FIX  306
#define GLOBEX_MDP3_UNDERLYING_ISSUER_SIZE 25

static unsigned
parse_globex_mdp3_underlying_issuer(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_underlying_issuer, tvb, offset, GLOBEX_MDP3_UNDERLYING_ISSUER_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_UNDERLYING_ISSUER_SIZE;
}

/* Underlying Maturity Date */
#define GLOBEX_MDP3_UNDERLYING_MATURITY_DATE_FIX  542
#define GLOBEX_MDP3_UNDERLYING_MATURITY_DATE_SIZE 2

static unsigned
parse_globex_mdp3_underlying_maturity_date(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    uint64_t value = tvb_get_letohs(tvb, offset);

    if (value == UINT16_MAX) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_globex_mdp3_underlying_maturity_date, tvb, offset, GLOBEX_MDP3_UNDERLYING_MATURITY_DATE_SIZE, &empty, "%s", "No Value");

        return offset + GLOBEX_MDP3_UNDERLYING_MATURITY_DATE_SIZE;
    }

    nstime_t date = { .secs = (time_t)value * 86400, .nsecs = 0 };

    proto_tree_add_time(tree, hf_globex_mdp3_underlying_maturity_date, tvb, offset, GLOBEX_MDP3_UNDERLYING_MATURITY_DATE_SIZE, &date);

    return offset + GLOBEX_MDP3_UNDERLYING_MATURITY_DATE_SIZE;
}

/* Underlying Max Life Time */
#define GLOBEX_MDP3_UNDERLYING_MAX_LIFE_TIME_FIX  37717
#define GLOBEX_MDP3_UNDERLYING_MAX_LIFE_TIME_SIZE 1

static unsigned
parse_globex_mdp3_underlying_max_life_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_underlying_max_life_time, tvb, offset, GLOBEX_MDP3_UNDERLYING_MAX_LIFE_TIME_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_UNDERLYING_MAX_LIFE_TIME_SIZE;
}

/* Underlying Min Days To Maturity */
#define GLOBEX_MDP3_UNDERLYING_MIN_DAYS_TO_MATURITY_FIX  37718
#define GLOBEX_MDP3_UNDERLYING_MIN_DAYS_TO_MATURITY_SIZE 2

static unsigned
parse_globex_mdp3_underlying_min_days_to_maturity(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_underlying_min_days_to_maturity, tvb, offset, GLOBEX_MDP3_UNDERLYING_MIN_DAYS_TO_MATURITY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_UNDERLYING_MIN_DAYS_TO_MATURITY_SIZE;
}

/* Underlying Product */
#define GLOBEX_MDP3_UNDERLYING_PRODUCT_FIX  462
#define GLOBEX_MDP3_UNDERLYING_PRODUCT_SIZE 1

static unsigned
parse_globex_mdp3_underlying_product(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_underlying_product, tvb, offset, GLOBEX_MDP3_UNDERLYING_PRODUCT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_UNDERLYING_PRODUCT_SIZE;
}

/* Underlying Product Optional */
#define GLOBEX_MDP3_UNDERLYING_PRODUCT_OPTIONAL_FIX  462
#define GLOBEX_MDP3_UNDERLYING_PRODUCT_OPTIONAL_SIZE 1

static unsigned
parse_globex_mdp3_underlying_product_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_underlying_product_optional, tvb, offset, GLOBEX_MDP3_UNDERLYING_PRODUCT_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_UNDERLYING_PRODUCT_OPTIONAL_SIZE;
}

/* Underlying Security Alt Id */
#define GLOBEX_MDP3_UNDERLYING_SECURITY_ALT_ID_FIX  458
#define GLOBEX_MDP3_UNDERLYING_SECURITY_ALT_ID_SIZE 12

static unsigned
parse_globex_mdp3_underlying_security_alt_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_underlying_security_alt_id, tvb, offset, GLOBEX_MDP3_UNDERLYING_SECURITY_ALT_ID_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_UNDERLYING_SECURITY_ALT_ID_SIZE;
}

/* Underlying Security Alt Id Source */
#define GLOBEX_MDP3_UNDERLYING_SECURITY_ALT_ID_SOURCE_FIX  459
#define GLOBEX_MDP3_UNDERLYING_SECURITY_ALT_ID_SOURCE_SIZE 1

static const value_string globex_mdp3_underlying_security_alt_id_source_vals[] = {
    { 1, "Cusip" },
    { 4, "Isin" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
globex_mdp3_format_underlying_security_alt_id_source(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == UINT8_MAX) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, globex_mdp3_underlying_security_alt_id_source_vals, "Unknown"), value);
}

static unsigned
parse_globex_mdp3_underlying_security_alt_id_source(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_underlying_security_alt_id_source, tvb, offset, GLOBEX_MDP3_UNDERLYING_SECURITY_ALT_ID_SOURCE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_UNDERLYING_SECURITY_ALT_ID_SOURCE_SIZE;
}

/* Underlying Security Id */
#define GLOBEX_MDP3_UNDERLYING_SECURITY_ID_FIX  309
#define GLOBEX_MDP3_UNDERLYING_SECURITY_ID_SIZE 4

static unsigned
parse_globex_mdp3_underlying_security_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_underlying_security_id, tvb, offset, GLOBEX_MDP3_UNDERLYING_SECURITY_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_UNDERLYING_SECURITY_ID_SIZE;
}

/* Underlying Security Id Optional */
#define GLOBEX_MDP3_UNDERLYING_SECURITY_ID_OPTIONAL_FIX  309
#define GLOBEX_MDP3_UNDERLYING_SECURITY_ID_OPTIONAL_SIZE 4

static unsigned
parse_globex_mdp3_underlying_security_id_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_underlying_security_id_optional, tvb, offset, GLOBEX_MDP3_UNDERLYING_SECURITY_ID_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_UNDERLYING_SECURITY_ID_OPTIONAL_SIZE;
}

/* Underlying Security Type */
#define GLOBEX_MDP3_UNDERLYING_SECURITY_TYPE_FIX  310
#define GLOBEX_MDP3_UNDERLYING_SECURITY_TYPE_SIZE 6

static unsigned
parse_globex_mdp3_underlying_security_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_underlying_security_type, tvb, offset, GLOBEX_MDP3_UNDERLYING_SECURITY_TYPE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_UNDERLYING_SECURITY_TYPE_SIZE;
}

/* Underlying Symbol */
#define GLOBEX_MDP3_UNDERLYING_SYMBOL_FIX  311
#define GLOBEX_MDP3_UNDERLYING_SYMBOL_SIZE 20

static unsigned
parse_globex_mdp3_underlying_symbol(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_underlying_symbol, tvb, offset, GLOBEX_MDP3_UNDERLYING_SYMBOL_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_UNDERLYING_SYMBOL_SIZE;
}

/* Unit Of Measure */
#define GLOBEX_MDP3_UNIT_OF_MEASURE_FIX  996
#define GLOBEX_MDP3_UNIT_OF_MEASURE_SIZE 30

static unsigned
parse_globex_mdp3_unit_of_measure(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_unit_of_measure, tvb, offset, GLOBEX_MDP3_UNIT_OF_MEASURE_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_UNIT_OF_MEASURE_SIZE;
}

/* Unit Of Measure Qty */
#define GLOBEX_MDP3_UNIT_OF_MEASURE_QTY_FIX  1147
#define GLOBEX_MDP3_UNIT_OF_MEASURE_QTY_SIZE 8

static unsigned
parse_globex_mdp3_unit_of_measure_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_unit_of_measure_qty, tvb, offset, GLOBEX_MDP3_UNIT_OF_MEASURE_QTY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_UNIT_OF_MEASURE_QTY_SIZE;
}

/* Unit Of Measure Qty V19 */
#define GLOBEX_MDP3_UNIT_OF_MEASURE_QTY_V19_FIX  1147
#define GLOBEX_MDP3_UNIT_OF_MEASURE_QTY_V19_SIZE 8

static unsigned
parse_globex_mdp3_unit_of_measure_qty_v19(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_unit_of_measure_qty_v19, tvb, offset, GLOBEX_MDP3_UNIT_OF_MEASURE_QTY_V19_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_UNIT_OF_MEASURE_QTY_V19_SIZE;
}

/* Unit Of Measure Qty Ex */
#define GLOBEX_MDP3_UNIT_OF_MEASURE_QTY_EX_FIX  1147
#define GLOBEX_MDP3_UNIT_OF_MEASURE_QTY_EX_SIZE 8

static unsigned
parse_globex_mdp3_unit_of_measure_qty_ex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_unit_of_measure_qty_ex, tvb, offset, GLOBEX_MDP3_UNIT_OF_MEASURE_QTY_EX_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_UNIT_OF_MEASURE_QTY_EX_SIZE;
}

/* User Defined Instrument */
#define GLOBEX_MDP3_USER_DEFINED_INSTRUMENT_FIX  9779
#define GLOBEX_MDP3_USER_DEFINED_INSTRUMENT_SIZE 1

static unsigned
parse_globex_mdp3_user_defined_instrument(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_user_defined_instrument, tvb, offset, GLOBEX_MDP3_USER_DEFINED_INSTRUMENT_SIZE, ENC_ASCII);

    return offset + GLOBEX_MDP3_USER_DEFINED_INSTRUMENT_SIZE;
}

/* Uuid */
#define GLOBEX_MDP3_UUID_FIX  39001
#define GLOBEX_MDP3_UUID_SIZE 8

static unsigned
parse_globex_mdp3_uuid(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_uuid, tvb, offset, GLOBEX_MDP3_UUID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_UUID_SIZE;
}

/* Version */
#define GLOBEX_MDP3_VERSION_SIZE 2

static unsigned
parse_globex_mdp3_version(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_version, tvb, offset, GLOBEX_MDP3_VERSION_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_VERSION_SIZE;
}

/* Week */
#define GLOBEX_MDP3_WEEK_SIZE 1

static unsigned
parse_globex_mdp3_week(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_week, tvb, offset, GLOBEX_MDP3_WEEK_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_WEEK_SIZE;
}

/* Workup Trading Status */
#define GLOBEX_MDP3_WORKUP_TRADING_STATUS_FIX  326
#define GLOBEX_MDP3_WORKUP_TRADING_STATUS_SIZE 1

static const value_string globex_mdp3_workup_trading_status_vals[] = {
    { 17, "Ready To Trade" },
    { 18, "Not Available For Trading" },
    { 201, "Private Workup" },
    { 202, "Public Workup" },
    { 0, NULL }
};

static unsigned
parse_globex_mdp3_workup_trading_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_workup_trading_status, tvb, offset, GLOBEX_MDP3_WORKUP_TRADING_STATUS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_WORKUP_TRADING_STATUS_SIZE;
}

/* Year */
#define GLOBEX_MDP3_YEAR_SIZE 2

static unsigned
parse_globex_mdp3_year(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_globex_mdp3_year, tvb, offset, GLOBEX_MDP3_YEAR_SIZE, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_YEAR_SIZE;
}

/*
 * Globex Mdp3 Structs
 */

/* Match Event Indicator */
#define GLOBEX_MDP3_MATCH_EVENT_INDICATOR_SIZE 1

static int * const globex_mdp3_match_event_indicator_fields[] = {
    &hf_globex_mdp3_end_of_event,
    &hf_globex_mdp3_reserved_7,
    &hf_globex_mdp3_recovery_msg,
    &hf_globex_mdp3_last_implied_msg,
    &hf_globex_mdp3_last_stats_msg,
    &hf_globex_mdp3_last_quote_msg,
    &hf_globex_mdp3_last_volume_msg,
    &hf_globex_mdp3_last_trade_msg,
    NULL
};

static unsigned
parse_globex_mdp3_match_event_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_globex_mdp3_match_event_indicator,
        ett_globex_mdp3_match_event_indicator, globex_mdp3_match_event_indicator_fields, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_MATCH_EVENT_INDICATOR_SIZE;
}

/* Settl Price Type */
#define GLOBEX_MDP3_SETTL_PRICE_TYPE_SIZE 1

static int * const globex_mdp3_settl_price_type_fields[] = {
    &hf_globex_mdp3_null_value,
    &hf_globex_mdp3_reserved_5_to_7,
    &hf_globex_mdp3_intraday,
    &hf_globex_mdp3_rounded,
    &hf_globex_mdp3_actual,
    &hf_globex_mdp3_final_daily,
    NULL
};

static unsigned
parse_globex_mdp3_settl_price_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_globex_mdp3_settl_price_type,
        ett_globex_mdp3_settl_price_type, globex_mdp3_settl_price_type_fields, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_SETTL_PRICE_TYPE_SIZE;
}

/* Inst Attrib Value */
#define GLOBEX_MDP3_INST_ATTRIB_VALUE_SIZE 4

static int * const globex_mdp3_inst_attrib_value_fields[] = {
    &hf_globex_mdp3_reserved_29_to_32,
    &hf_globex_mdp3_hedge_instrument,
    &hf_globex_mdp3_efix_instrument,
    &hf_globex_mdp3_mtf_regulated,
    &hf_globex_mdp3_sef_regulated,
    &hf_globex_mdp3_is_aon_instrument,
    &hf_globex_mdp3_inverted_book,
    &hf_globex_mdp3_variable_cab_eligible,
    &hf_globex_mdp3_triangulation_eligible,
    &hf_globex_mdp3_implied_matching_eligibility,
    &hf_globex_mdp3_gt_orders_eligibility,
    &hf_globex_mdp3_daily_product_eligibility,
    &hf_globex_mdp3_variable_product_eligibility,
    &hf_globex_mdp3_decaying_product_eligibility,
    &hf_globex_mdp3_zero_price_outright_eligible,
    &hf_globex_mdp3_rfq_cross_eligible,
    &hf_globex_mdp3_volatility_quoted_option,
    &hf_globex_mdp3_is_fractional,
    &hf_globex_mdp3_negative_price_outright_eligible,
    &hf_globex_mdp3_negative_strike_eligible,
    &hf_globex_mdp3_ilink_indicative_mass_quoting_eligible,
    &hf_globex_mdp3_otc_eligible,
    &hf_globex_mdp3_efr_eligible,
    &hf_globex_mdp3_efs_eligible,
    &hf_globex_mdp3_ebf_eligible,
    &hf_globex_mdp3_efp_eligible,
    &hf_globex_mdp3_block_trade_eligible,
    &hf_globex_mdp3_order_cross_eligible,
    &hf_globex_mdp3_electronic_match_eligible,
    NULL
};

static unsigned
parse_globex_mdp3_inst_attrib_value(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_globex_mdp3_inst_attrib_value,
        ett_globex_mdp3_inst_attrib_value, globex_mdp3_inst_attrib_value_fields, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_INST_ATTRIB_VALUE_SIZE;
}

/* Inst Attrib Value */
#define GLOBEX_MDP3_INST_ATTRIB_VALUE_V111_SIZE 4

static int * const globex_mdp3_inst_attrib_value_v111_fields[] = {
    &hf_globex_mdp3_reserved_25_to_32,
    &hf_globex_mdp3_is_aon_instrument,
    &hf_globex_mdp3_inverted_book,
    &hf_globex_mdp3_variable_cab_eligible,
    &hf_globex_mdp3_triangulation_eligible,
    &hf_globex_mdp3_implied_matching_eligibility,
    &hf_globex_mdp3_gt_orders_eligibility,
    &hf_globex_mdp3_daily_product_eligibility,
    &hf_globex_mdp3_variable_product_eligibility,
    &hf_globex_mdp3_decaying_product_eligibility,
    &hf_globex_mdp3_zero_price_outright_eligible,
    &hf_globex_mdp3_rfq_cross_eligible,
    &hf_globex_mdp3_volatility_quoted_option,
    &hf_globex_mdp3_is_fractional,
    &hf_globex_mdp3_negative_price_outright_eligible,
    &hf_globex_mdp3_negative_strike_eligible,
    &hf_globex_mdp3_ilink_indicative_mass_quoting_eligible,
    &hf_globex_mdp3_otc_eligible,
    &hf_globex_mdp3_efr_eligible,
    &hf_globex_mdp3_efs_eligible,
    &hf_globex_mdp3_ebf_eligible,
    &hf_globex_mdp3_efp_eligible,
    &hf_globex_mdp3_block_trade_eligible,
    &hf_globex_mdp3_order_cross_eligible,
    &hf_globex_mdp3_electronic_match_eligible,
    NULL
};

static unsigned
parse_globex_mdp3_inst_attrib_value_v111(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_globex_mdp3_inst_attrib_value_v111,
        ett_globex_mdp3_inst_attrib_value_v111, globex_mdp3_inst_attrib_value_v111_fields, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_INST_ATTRIB_VALUE_V111_SIZE;
}

/* Inst Attrib Value */
#define GLOBEX_MDP3_INST_ATTRIB_VALUE_V19_SIZE 4

static int * const globex_mdp3_inst_attrib_value_v19_fields[] = {
    &hf_globex_mdp3_reserved_23_to_32,
    &hf_globex_mdp3_variable_cab_eligible,
    &hf_globex_mdp3_triangulation_eligible,
    &hf_globex_mdp3_implied_matching_eligibility,
    &hf_globex_mdp3_gt_orders_eligibility,
    &hf_globex_mdp3_daily_product_eligibility,
    &hf_globex_mdp3_variable_product_eligibility,
    &hf_globex_mdp3_decaying_product_eligibility,
    &hf_globex_mdp3_zero_price_outright_eligible,
    &hf_globex_mdp3_rfq_cross_eligible,
    &hf_globex_mdp3_volatility_quoted_option,
    &hf_globex_mdp3_is_fractional,
    &hf_globex_mdp3_negative_price_outright_eligible,
    &hf_globex_mdp3_negative_strike_eligible,
    &hf_globex_mdp3_ilink_indicative_mass_quoting_eligible,
    &hf_globex_mdp3_otc_eligible,
    &hf_globex_mdp3_efr_eligible,
    &hf_globex_mdp3_efs_eligible,
    &hf_globex_mdp3_ebf_eligible,
    &hf_globex_mdp3_efp_eligible,
    &hf_globex_mdp3_block_trade_eligible,
    &hf_globex_mdp3_order_cross_eligible,
    &hf_globex_mdp3_electronic_match_eligible,
    NULL
};

static unsigned
parse_globex_mdp3_inst_attrib_value_v19(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_globex_mdp3_inst_attrib_value_v19,
        ett_globex_mdp3_inst_attrib_value_v19, globex_mdp3_inst_attrib_value_v19_fields, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_INST_ATTRIB_VALUE_V19_SIZE;
}

/* Settl Price Type */
#define GLOBEX_MDP3_SETTL_PRICE_TYPE_V18_SIZE 1

static int * const globex_mdp3_settl_price_type_v18_fields[] = {
    &hf_globex_mdp3_null_value,
    &hf_globex_mdp3_reserved_5_to_7,
    &hf_globex_mdp3_intraday,
    &hf_globex_mdp3_rounded,
    &hf_globex_mdp3_actual,
    &hf_globex_mdp3_final,
    NULL
};

static unsigned
parse_globex_mdp3_settl_price_type_v18(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_globex_mdp3_settl_price_type_v18,
        ett_globex_mdp3_settl_price_type_v18, globex_mdp3_settl_price_type_v18_fields, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_SETTL_PRICE_TYPE_V18_SIZE;
}

/* Inst Attrib Value */
#define GLOBEX_MDP3_INST_ATTRIB_VALUE_V18_SIZE 4

static int * const globex_mdp3_inst_attrib_value_v18_fields[] = {
    &hf_globex_mdp3_reserved_21_to_32,
    &hf_globex_mdp3_implied_matching_eligibility,
    &hf_globex_mdp3_gt_orders_eligibility,
    &hf_globex_mdp3_daily_product_eligibility,
    &hf_globex_mdp3_variable_product_eligibility,
    &hf_globex_mdp3_decaying_product_eligibility,
    &hf_globex_mdp3_zero_price_outright_eligible,
    &hf_globex_mdp3_rfq_cross_eligible,
    &hf_globex_mdp3_volatility_quoted_option,
    &hf_globex_mdp3_is_fractional,
    &hf_globex_mdp3_negative_price_outright_eligible,
    &hf_globex_mdp3_negative_strike_eligible,
    &hf_globex_mdp3_ilink_indicative_mass_quoting_eligible,
    &hf_globex_mdp3_otc_eligible,
    &hf_globex_mdp3_efr_eligible,
    &hf_globex_mdp3_efs_eligible,
    &hf_globex_mdp3_ebf_eligible,
    &hf_globex_mdp3_efp_eligible,
    &hf_globex_mdp3_block_trade_eligible,
    &hf_globex_mdp3_order_cross_eligible,
    &hf_globex_mdp3_electronic_match_eligible,
    NULL
};

static unsigned
parse_globex_mdp3_inst_attrib_value_v18(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_globex_mdp3_inst_attrib_value_v18,
        ett_globex_mdp3_inst_attrib_value_v18, globex_mdp3_inst_attrib_value_v18_fields, ENC_LITTLE_ENDIAN);

    return offset + GLOBEX_MDP3_INST_ATTRIB_VALUE_V18_SIZE;
}

/* Message and group dissect methods */
static unsigned dissect_globex_mdp3_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_simple_binary_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_mktdata(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_mdpsessionmgmt(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_channel_reset(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_channel_reset_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_group_size(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_channel_reset_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_admin_login(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_admin_logout(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_security_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_incremental_refresh_volume(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_volume_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_volume_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_quote_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_related_sym_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_related_sym_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_book(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_book_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_book_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_incremental_refresh_book_order_id_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_group_size_8_byte(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_book_order_id_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_order_book(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_order_book_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_order_book_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_trade_summary(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_summary_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_summary_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_summary_order_id_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_summary_order_id_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_daily_statistics(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_daily_statistics_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_daily_statistics_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_limits_banding(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_limits_banding_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_limits_banding_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_session_statistics(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_session_statistics_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_session_statistics_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_snapshot_full_refresh(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_order_book(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_order_book_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_order_book_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_instrument_definition_future(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_maturity_month_year(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_events_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_events_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_feed_types_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_feed_types_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_inst_attrib_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_inst_attrib_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_lot_type_rules_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_lot_type_rules_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_instrument_definition_option(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_option_underlyings_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_option_underlyings_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_option_related_instruments_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_option_related_instruments_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_instrument_definition_spread(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_instrument_definition_fixed_income(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_repo(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_repo_underlyings_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_repo_underlyings_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_repo_related_instruments_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_repo_related_instruments_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_broken_dates_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_broken_dates_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_snapshot_refresh_top_orders(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_refresh_top_orders_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_refresh_top_orders_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_security_status_workup(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_security_status_workup_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_security_status_workup_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_tcp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_tcp_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_tcp_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_collateral_market_value(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_collateral_market_value_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_collateral_market_value_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_instrument_definition_fx(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_fx_lot_type_rules_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_fx_lot_type_rules_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_trading_sessions_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_trading_sessions_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_book_long_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_book_long_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_book_long_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_incremental_refresh_book_long_order_id_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_book_long_order_id_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_trade_summary_long_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_summary_long_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_summary_long_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_summary_long_order_id_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_summary_long_order_id_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_volume_long_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_volume_long_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_volume_long_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_session_statistics_long_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_session_statistics_long_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_session_statistics_long_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_tcp_long_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshotfull_refresh_tcp_long_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshotfull_refresh_tcp_long_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_long_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_long_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_long_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_negotiate(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_negotiation_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_negotiation_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_terminate(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_market_data_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_market_data_request_security_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_market_data_request_security_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_market_data_request_related_symbol_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_market_data_request_related_symbol_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_request_ack(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_request_ack_security_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_request_ack_security_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_request_ack_related_symbol_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_request_ack_related_symbol_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_request_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_security_list_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_security_list_request_security_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_security_list_request_security_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_security_list_request_related_symbol_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_security_list_request_related_symbol_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_security_status_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_security_status_request_security_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_security_status_request_security_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_security_status_request_related_symbol_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_security_status_request_related_symbol_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_client_technical_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_server_technical_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_mktdata_v112(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_repo_v112(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_fx_v112(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_mktdata_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_incremental_refresh_trade_summary_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_summary_groups_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_summary_group_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_instrument_definition_future_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_inst_attrib_groups_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_inst_attrib_group_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_instrument_definition_option_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_spread_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_fixed_income_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_repo_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_mktdata_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_incremental_refresh_trade_summary_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_future_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_option_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_spread_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_fixed_income_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_repo_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_repo_underlyings_groups_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_repo_underlyings_group_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_mktdata_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_admin_logout_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_future_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_inst_attrib_groups_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_inst_attrib_group_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_instrument_definition_spread_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_legacy_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_legacy_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_book_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_book_legacy_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_book_legacy_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_incremental_refresh_book_order_id_groups_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_book_order_id_group_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_daily_statistics_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_daily_statistics_legacy_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_daily_statistics_legacy_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_limits_banding_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_limits_banding_legacy_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_limits_banding_legacy_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_session_statistics_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_session_statistics_legacy_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_session_statistics_legacy_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_legacy_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_legacy_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_quote_request_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_related_sym_groups_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_related_sym_group_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_instrument_definition_option_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_incremental_refresh_trade_summary_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_summary_legacy_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_summary_legacy_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_order_book_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_order_book_legacy_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_order_book_legacy_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_order_book_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_order_book_legacy_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_order_book_legacy_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_book_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_book_groups_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_book_group_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_order_book_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_order_book_groups_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_order_book_group_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_trade_summary_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_incremental_refresh_limits_banding_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_limits_banding_groups_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_limits_banding_group_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_order_book_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_order_book_groups_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_order_book_group_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_instrument_definition_future_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_option_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_spread_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_legs_groups_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_legs_group_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_mktdata_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_admin_logout_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_future_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_inst_attrib_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_inst_attrib_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_instrument_definition_spread_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_incremental_refresh_book_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_book_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_book_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_daily_statistics_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_daily_statistics_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_daily_statistics_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_limits_banding_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_limits_banding_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_limits_banding_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_session_statistics_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_session_statistics_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_session_statistics_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_trade(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_volume_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_volume_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_volume_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_quote_request_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_option_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_incremental_refresh_trade_summary_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_summary_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_summary_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_order_book_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_order_book_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_order_book_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_order_book_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_order_book_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_order_book_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_mktdata_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_admin_logout_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_future_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_spread_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_incremental_refresh_book_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_incremental_refresh_daily_statistics_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_incremental_refresh_session_statistics_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_session_statistics_groups_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_session_statistics_group_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_md_incremental_refresh_volume_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_quote_request_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_option_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_incremental_refresh_trade_summary_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_summary_groups_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_incremental_refresh_trade_summary_group_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_globex_mdp3_mktdata_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_admin_logout_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_future_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_spread_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_incremental_refresh_book_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_incremental_refresh_daily_statistics_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_incremental_refresh_session_statistics_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_incremental_refresh_volume_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_snapshot_full_refresh_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_quote_request_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_instrument_definition_option_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_md_incremental_refresh_trade_summary_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_globex_mdp3_udp_packet_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id);
static unsigned dissect_globex_mdp3_udp_packet_payload_v112(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id);
static unsigned dissect_globex_mdp3_udp_packet_payload_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id);
static unsigned dissect_globex_mdp3_udp_packet_payload_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id);
static unsigned dissect_globex_mdp3_udp_packet_payload_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id);
static unsigned dissect_globex_mdp3_udp_packet_payload_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id);
static unsigned dissect_globex_mdp3_udp_packet_payload_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id);
static unsigned dissect_globex_mdp3_udp_packet_payload_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id);
static unsigned dissect_globex_mdp3_mktdata_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_mktdata_payload_v112(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_mktdata_payload_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_mktdata_payload_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_mktdata_payload_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_mktdata_payload_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_mktdata_payload_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_mktdata_payload_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_mdpsessionmgmt_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_client_tcp_packet_client_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_server_tcp_packet_server_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_server_tcp_packet_server_payload_v112(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_server_tcp_packet_server_payload_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_server_tcp_packet_server_payload_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_server_tcp_packet_server_payload_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_server_tcp_packet_server_payload_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_server_tcp_packet_server_payload_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_globex_mdp3_server_tcp_packet_server_payload_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);

/* Message Header */
static unsigned
dissect_globex_mdp3_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_message_header, &item, "Message Header");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_message_size(tvb, pinfo, group, offset);
    offset = dissect_globex_mdp3_simple_binary_header(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Simple Binary Header */
static unsigned
dissect_globex_mdp3_simple_binary_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_simple_binary_header, &item, "Simple Binary Header");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_block_length(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_template_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_schema_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_version(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mktdata Message */
static unsigned
dissect_globex_mdp3_mktdata(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_globex_mdp3_mktdata_payload(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* Mdpsessionmgmt Message */
static unsigned
dissect_globex_mdp3_mdpsessionmgmt(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_globex_mdp3_mdpsessionmgmt_payload(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* Channel Reset */
static unsigned
dissect_globex_mdp3_channel_reset(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_channel_reset_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Channel Reset Groups */
static unsigned
dissect_globex_mdp3_channel_reset_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_channel_reset_groups, &item, "Channel Reset Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Channel Reset Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_channel_reset_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Group Size */
static unsigned
dissect_globex_mdp3_group_size(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_group_size, &item, "Group Size");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_block_length(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_num_in_group(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Channel Reset Group */
static unsigned
dissect_globex_mdp3_channel_reset_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_channel_reset_group, &item, "Channel Reset Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_channel_reset_group, &item, "Channel Reset Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_appl_id(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Admin Login */
static unsigned
dissect_globex_mdp3_admin_login(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_heart_bt_int(tvb, pinfo, tree, offset);

    return offset;
}

/* Admin Logout */
static unsigned
dissect_globex_mdp3_admin_logout(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_logout_text(tvb, pinfo, tree, offset);

    return offset;
}

/* Security Status */
static unsigned
dissect_globex_mdp3_security_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trade_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_halt_reason(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_trading_event(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Incremental Refresh Volume */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_volume(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_volume_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Volume Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_volume_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_volume_groups, &item, "Incremental Refresh Volume Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Volume Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_volume_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Volume Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_volume_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_volume_group, &item, "Incremental Refresh Volume Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_volume_group, &item, "Incremental Refresh Volume Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_size_short(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_3, tvb, offset, GLOBEX_MDP3_PADDING_3_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_3_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Quote Request */
static unsigned
dissect_globex_mdp3_quote_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_quote_req_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_3, tvb, offset, GLOBEX_MDP3_PADDING_3_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_3_SIZE;
    offset = dissect_globex_mdp3_related_sym_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Related Sym Groups */
static unsigned
dissect_globex_mdp3_related_sym_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_related_sym_groups, &item, "Related Sym Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Related Sym Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_related_sym_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Related Sym Group */
static unsigned
dissect_globex_mdp3_related_sym_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_related_sym_group, &item, "Related Sym Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_related_sym_group, &item, "Related Sym Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_symbol(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_order_qty(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_quote_type(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_side_optional(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Book */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_book(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_book_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_incremental_refresh_book_order_id_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Book Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_book_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_groups, &item, "Incremental Refresh Book Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Book Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_book_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Book Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_book_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_group, &item, "Incremental Refresh Book Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_group, &item, "Incremental Refresh Book Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_optional_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_short_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_price_level(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_book(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_tradeable_size(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_1, tvb, offset, GLOBEX_MDP3_PADDING_1_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_1_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Book Order Id Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_book_order_id_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_order_id_groups, &item, "Incremental Refresh Book Order Id Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size_8_byte(tvb, pinfo, group, offset);

    /* Incremental Refresh Book Order Id Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 7);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_book_order_id_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Group Size 8 Byte */
static unsigned
dissect_globex_mdp3_group_size_8_byte(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_group_size_8_byte, &item, "Group Size 8 Byte");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_block_length(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_5, tvb, offset, GLOBEX_MDP3_PADDING_5_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_5_SIZE;
    offset = parse_globex_mdp3_num_in_group(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Book Order Id Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_book_order_id_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_order_id_group, &item, "Incremental Refresh Book Order Id Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_order_id_group, &item, "Incremental Refresh Book Order Id Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_order_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_order_priority_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_display_qty_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_reference_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_order_update_action(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Order Book */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_order_book(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_order_book_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Order Book Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_order_book_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_order_book_groups, &item, "Incremental Refresh Order Book Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Order Book Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_order_book_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Order Book Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_order_book_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_order_book_group, &item, "Incremental Refresh Order Book Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_order_book_group, &item, "Incremental Refresh Order Book Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_order_id_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_order_priority_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_px_optional_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_display_qty_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_book(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_6, tvb, offset, GLOBEX_MDP3_PADDING_6_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_6_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Trade Summary */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_trade_summary(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_order_id_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Trade Summary Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_summary_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_groups, &item, "Incremental Refresh Trade Summary Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Trade Summary Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_trade_summary_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Trade Summary Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_summary_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_group, &item, "Incremental Refresh Trade Summary Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_group, &item, "Incremental Refresh Trade Summary Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_short(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_aggressor_side(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_trade_entry_optional(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Trade Summary Order Id Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_summary_order_id_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_order_id_groups, &item, "Incremental Refresh Trade Summary Order Id Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size_8_byte(tvb, pinfo, group, offset);

    /* Incremental Refresh Trade Summary Order Id Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 7);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_trade_summary_order_id_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Trade Summary Order Id Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_summary_order_id_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_order_id_group, &item, "Incremental Refresh Trade Summary Order Id Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_order_id_group, &item, "Incremental Refresh Trade Summary Order Id Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_order_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_last_qty(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_4, tvb, offset, GLOBEX_MDP3_PADDING_4_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_4_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Daily Statistics */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_daily_statistics(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_daily_statistics_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Daily Statistics Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_daily_statistics_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_daily_statistics_groups, &item, "Incremental Refresh Daily Statistics Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Daily Statistics Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_daily_statistics_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Daily Statistics Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_daily_statistics_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_daily_statistics_group, &item, "Incremental Refresh Daily Statistics Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_daily_statistics_group, &item, "Incremental Refresh Daily Statistics Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_optional_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_short_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_daily_statistics(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_7, tvb, offset, GLOBEX_MDP3_PADDING_7_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_7_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Limits Banding */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_limits_banding(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_limits_banding_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Limits Banding Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_limits_banding_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_limits_banding_groups, &item, "Incremental Refresh Limits Banding Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Limits Banding Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_limits_banding_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Limits Banding Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_limits_banding_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_limits_banding_group, &item, "Incremental Refresh Limits Banding Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_limits_banding_group, &item, "Incremental Refresh Limits Banding Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Session Statistics */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_session_statistics(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_session_statistics_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Session Statistics Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_session_statistics_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_session_statistics_groups, &item, "Incremental Refresh Session Statistics Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Session Statistics Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_session_statistics_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Session Statistics Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_session_statistics_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_session_statistics_group, &item, "Incremental Refresh Session Statistics Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_session_statistics_group, &item, "Incremental Refresh Session Statistics Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_open_close_settl_flag(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_statistics(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_short_optional(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_1, tvb, offset, GLOBEX_MDP3_PADDING_1_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_1_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trade_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_snapshot_full_refresh_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Full Refresh Groups */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_groups, &item, "Snapshot Full Refresh Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Snapshot Full Refresh Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_snapshot_full_refresh_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh Group */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_group, &item, "Snapshot Full Refresh Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_group, &item, "Snapshot Full Refresh Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_optional_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_short_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_price_level_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_open_close_settl_flag(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh Order Book */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_order_book(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_no_chunks(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_current_chunk(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_snapshot_full_refresh_order_book_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Full Refresh Order Book Groups */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_order_book_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_order_book_groups, &item, "Snapshot Full Refresh Order Book Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Snapshot Full Refresh Order Book Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_snapshot_full_refresh_order_book_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh Order Book Group */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_order_book_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_order_book_group, &item, "Snapshot Full Refresh Order Book Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_order_book_group, &item, "Snapshot Full Refresh Order Book Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_order_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_order_priority_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_px_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_display_qty(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_book(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Instrument Definition Future */
static unsigned
dissect_globex_mdp3_md_instrument_definition_future(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_decay_quantity(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_decay_start_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_original_contract_size(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_contract_multiplier(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_contract_multiplier_unit(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_flow_schedule_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Maturity Month Year */
static unsigned
dissect_globex_mdp3_maturity_month_year(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_maturity_month_year, &item, "Maturity Month Year");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_year(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_month(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_day(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_week(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Events Groups */
static unsigned
dissect_globex_mdp3_events_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_events_groups, &item, "Events Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Events Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_events_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Events Group */
static unsigned
dissect_globex_mdp3_events_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_events_group, &item, "Events Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_events_group, &item, "Events Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_event_type(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_event_time(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Feed Types Groups */
static unsigned
dissect_globex_mdp3_feed_types_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_feed_types_groups, &item, "Feed Types Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Feed Types Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_feed_types_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Feed Types Group */
static unsigned
dissect_globex_mdp3_feed_types_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_feed_types_group, &item, "Feed Types Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_feed_types_group, &item, "Feed Types Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_feed_type(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_market_depth(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Inst Attrib Groups */
static unsigned
dissect_globex_mdp3_inst_attrib_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_inst_attrib_groups, &item, "Inst Attrib Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Inst Attrib Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_inst_attrib_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Inst Attrib Group */
static unsigned
dissect_globex_mdp3_inst_attrib_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_inst_attrib_group, &item, "Inst Attrib Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_inst_attrib_group, &item, "Inst Attrib Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_inst_attrib_value(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Lot Type Rules Groups */
static unsigned
dissect_globex_mdp3_lot_type_rules_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_lot_type_rules_groups, &item, "Lot Type Rules Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Lot Type Rules Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_lot_type_rules_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Lot Type Rules Group */
static unsigned
dissect_globex_mdp3_lot_type_rules_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_lot_type_rules_group, &item, "Lot Type Rules Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_lot_type_rules_group, &item, "Lot Type Rules Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_lot_type(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_min_lot_size(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Instrument Definition Option */
static unsigned
dissect_globex_mdp3_md_instrument_definition_option(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_put_or_call(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_strike_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_strike_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_cab_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_optional_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tick_rule(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_option_underlyings_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_option_related_instruments_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Option Underlyings Groups */
static unsigned
dissect_globex_mdp3_option_underlyings_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_option_underlyings_groups, &item, "Option Underlyings Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Option Underlyings Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_option_underlyings_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Option Underlyings Group */
static unsigned
dissect_globex_mdp3_option_underlyings_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_option_underlyings_group, &item, "Option Underlyings Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_option_underlyings_group, &item, "Option Underlyings Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_underlying_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_symbol(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Option Related Instruments Groups */
static unsigned
dissect_globex_mdp3_option_related_instruments_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_option_related_instruments_groups, &item, "Option Related Instruments Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Option Related Instruments Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_option_related_instruments_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Option Related Instruments Group */
static unsigned
dissect_globex_mdp3_option_related_instruments_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_option_related_instruments_group, &item, "Option Related Instruments Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_option_related_instruments_group, &item, "Option Related Instruments Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_related_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_related_symbol(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Instrument Definition Spread */
static unsigned
dissect_globex_mdp3_md_instrument_definition_spread(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_optional_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_ratio(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tick_rule(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_quote_method(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_risk_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_financial_instrument_full_name(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Legs Groups */
static unsigned
dissect_globex_mdp3_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_legs_groups, &item, "Legs Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Legs Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_legs_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Legs Group */
static unsigned
dissect_globex_mdp3_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_legs_group, &item, "Legs Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_legs_group, &item, "Legs Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_leg_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_leg_side(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_leg_ratio_qty(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_leg_price(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_leg_option_delta(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Instrument Definition Fixed Income */
static unsigned
dissect_globex_mdp3_md_instrument_definition_fixed_income(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_optional_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_issue_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_dated_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_maturity_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_coupon_rate(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_par_value(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_coupon_frequency_unit(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_coupon_frequency_period(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_coupon_day_count(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_country_of_issue(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_issuer(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_financial_instrument_full_name(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_alt_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_alt_id_source(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_quote_method(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_party_role_clearing_org(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_risk_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Repo */
static unsigned
dissect_globex_mdp3_md_instrument_definition_repo(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_financial_instrument_full_name(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_party_role_clearing_org(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_start_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_end_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_termination_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_repo_sub_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_money_or_par(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_no_of_substitutions(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_quote_method(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_risk_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_term_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_broken_date_term_type(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_repo_underlyings_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_repo_related_instruments_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_broken_dates_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Repo Underlyings Groups */
static unsigned
dissect_globex_mdp3_repo_underlyings_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_repo_underlyings_groups, &item, "Repo Underlyings Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Repo Underlyings Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_repo_underlyings_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Repo Underlyings Group */
static unsigned
dissect_globex_mdp3_repo_underlyings_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_repo_underlyings_group, &item, "Repo Underlyings Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_repo_underlyings_group, &item, "Repo Underlyings Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_underlying_symbol(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_security_id_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_security_alt_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_security_alt_id_source(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_financial_instrument_full_name(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_security_type(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_country_of_issue(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_issuer(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_max_life_time(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_min_days_to_maturity(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_instrument_guid_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_maturity_date(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Repo Related Instruments Groups */
static unsigned
dissect_globex_mdp3_repo_related_instruments_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_repo_related_instruments_groups, &item, "Repo Related Instruments Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Repo Related Instruments Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_repo_related_instruments_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Repo Related Instruments Group */
static unsigned
dissect_globex_mdp3_repo_related_instruments_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_repo_related_instruments_group, &item, "Repo Related Instruments Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_repo_related_instruments_group, &item, "Repo Related Instruments Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_related_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_related_symbol(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_related_instrument_guid(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Broken Dates Groups */
static unsigned
dissect_globex_mdp3_broken_dates_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_broken_dates_groups, &item, "Broken Dates Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Broken Dates Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_broken_dates_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Broken Dates Group */
static unsigned
dissect_globex_mdp3_broken_dates_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_broken_dates_group, &item, "Broken Dates Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_broken_dates_group, &item, "Broken Dates Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_broken_date_guid(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_broken_date_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_broken_date_start(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_broken_date_end(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Refresh Top Orders */
static unsigned
dissect_globex_mdp3_snapshot_refresh_top_orders(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_snapshot_refresh_top_orders_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Refresh Top Orders Groups */
static unsigned
dissect_globex_mdp3_snapshot_refresh_top_orders_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_refresh_top_orders_groups, &item, "Snapshot Refresh Top Orders Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Snapshot Refresh Top Orders Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_snapshot_refresh_top_orders_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Refresh Top Orders Group */
static unsigned
dissect_globex_mdp3_snapshot_refresh_top_orders_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_refresh_top_orders_group, &item, "Snapshot Refresh Top Orders Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_refresh_top_orders_group, &item, "Snapshot Refresh Top Orders Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_order_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_order_priority(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_px_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_display_qty(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_book(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Security Status Workup */
static unsigned
dissect_globex_mdp3_security_status_workup(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_entry_px_optional_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trade_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trade_link_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_workup_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_halt_reason(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_trading_event(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_security_status_workup_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Security Status Workup Groups */
static unsigned
dissect_globex_mdp3_security_status_workup_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_security_status_workup_groups, &item, "Security Status Workup Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Security Status Workup Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_security_status_workup_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Security Status Workup Group */
static unsigned
dissect_globex_mdp3_security_status_workup_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_security_status_workup_group, &item, "Security Status Workup Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_security_status_workup_group, &item, "Security Status Workup Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_order_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_side(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_aggressor_indicator(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh Tcp */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_tcp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_snapshot_full_refresh_tcp_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Full Refresh Tcp Groups */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_tcp_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_tcp_groups, &item, "Snapshot Full Refresh Tcp Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Snapshot Full Refresh Tcp Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_snapshot_full_refresh_tcp_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh Tcp Group */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_tcp_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_tcp_group, &item, "Snapshot Full Refresh Tcp Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_tcp_group, &item, "Snapshot Full Refresh Tcp Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_optional_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_short_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_tradeable_size(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_price_level_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_open_close_settl_flag(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Collateral Market Value */
static unsigned
dissect_globex_mdp3_collateral_market_value(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_collateral_market_value_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Collateral Market Value Groups */
static unsigned
dissect_globex_mdp3_collateral_market_value_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_collateral_market_value_groups, &item, "Collateral Market Value Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Collateral Market Value Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_collateral_market_value_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Collateral Market Value Group */
static unsigned
dissect_globex_mdp3_collateral_market_value_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_collateral_market_value_group, &item, "Collateral Market Value Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_collateral_market_value_group, &item, "Collateral Market Value Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_underlying_security_alt_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_security_alt_id_source(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_collateral_market_price(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_dirty_price(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_instrument_guid(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_stream_id(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Instrument Definition Fx */
static unsigned
dissect_globex_mdp3_md_instrument_definition_fx(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_quote_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_precision(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_financial_instrument_full_name(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_fx_currency_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_intervening_days(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_fx_benchmark_rate_fix(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_rate_source(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_fix_rate_local_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_fix_rate_local_time_zone(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_quote_life(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_discretion_offset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settlement_locale(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_alt_min_price_increment(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_alt_min_quote_life(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_alt_price_increment_constraint(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_bid_ask_constraint(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_fx_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_trading_sessions_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Fx Lot Type Rules Groups */
static unsigned
dissect_globex_mdp3_fx_lot_type_rules_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_fx_lot_type_rules_groups, &item, "Fx Lot Type Rules Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Fx Lot Type Rules Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_fx_lot_type_rules_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Fx Lot Type Rules Group */
static unsigned
dissect_globex_mdp3_fx_lot_type_rules_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_fx_lot_type_rules_group, &item, "Fx Lot Type Rules Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_fx_lot_type_rules_group, &item, "Fx Lot Type Rules Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_lot_type(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_fx_min_lot_size(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Trading Sessions Groups */
static unsigned
dissect_globex_mdp3_trading_sessions_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_trading_sessions_groups, &item, "Trading Sessions Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Trading Sessions Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_trading_sessions_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Trading Sessions Group */
static unsigned
dissect_globex_mdp3_trading_sessions_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_trading_sessions_group, &item, "Trading Sessions Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_trading_sessions_group, &item, "Trading Sessions Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_trade_date(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_settl_date(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_maturity_date(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_alt_id(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Book Long Qty */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_book_long_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_book_long_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_incremental_refresh_book_long_order_id_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Book Long Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_book_long_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_long_groups, &item, "Incremental Refresh Book Long Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Book Long Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_book_long_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Book Long Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_book_long_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_long_group, &item, "Incremental Refresh Book Long Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_long_group, &item, "Incremental Refresh Book Long Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_optional_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_price_level(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_book(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_1, tvb, offset, GLOBEX_MDP3_PADDING_1_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_1_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Book Long Order Id Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_book_long_order_id_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_long_order_id_groups, &item, "Incremental Refresh Book Long Order Id Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size_8_byte(tvb, pinfo, group, offset);

    /* Incremental Refresh Book Long Order Id Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 7);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_book_long_order_id_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Book Long Order Id Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_book_long_order_id_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_long_order_id_group, &item, "Incremental Refresh Book Long Order Id Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_long_order_id_group, &item, "Incremental Refresh Book Long Order Id Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_order_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_order_priority_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_display_qty_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_reference_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_order_update_action(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Trade Summary Long Qty */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_trade_summary_long_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_long_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_long_order_id_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Trade Summary Long Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_summary_long_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_long_groups, &item, "Incremental Refresh Trade Summary Long Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Trade Summary Long Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_trade_summary_long_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Trade Summary Long Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_summary_long_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_long_group, &item, "Incremental Refresh Trade Summary Long Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_long_group, &item, "Incremental Refresh Trade Summary Long Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_trade_entry(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_aggressor_side(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_6, tvb, offset, GLOBEX_MDP3_PADDING_6_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_6_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Trade Summary Long Order Id Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_summary_long_order_id_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_long_order_id_groups, &item, "Incremental Refresh Trade Summary Long Order Id Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size_8_byte(tvb, pinfo, group, offset);

    /* Incremental Refresh Trade Summary Long Order Id Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 7);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_trade_summary_long_order_id_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Trade Summary Long Order Id Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_summary_long_order_id_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_long_order_id_group, &item, "Incremental Refresh Trade Summary Long Order Id Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_long_order_id_group, &item, "Incremental Refresh Trade Summary Long Order Id Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_order_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_last_qty(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_4, tvb, offset, GLOBEX_MDP3_PADDING_4_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_4_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Volume Long Qty */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_volume_long_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_volume_long_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Volume Long Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_volume_long_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_volume_long_groups, &item, "Incremental Refresh Volume Long Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Volume Long Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_volume_long_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Volume Long Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_volume_long_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_volume_long_group, &item, "Incremental Refresh Volume Long Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_volume_long_group, &item, "Incremental Refresh Volume Long Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_size(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_7, tvb, offset, GLOBEX_MDP3_PADDING_7_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_7_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Session Statistics Long Qty */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_session_statistics_long_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_session_statistics_long_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Session Statistics Long Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_session_statistics_long_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_session_statistics_long_groups, &item, "Incremental Refresh Session Statistics Long Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Session Statistics Long Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_session_statistics_long_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Session Statistics Long Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_session_statistics_long_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_session_statistics_long_group, &item, "Incremental Refresh Session Statistics Long Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_session_statistics_long_group, &item, "Incremental Refresh Session Statistics Long Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_open_close_settl_flag(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_statistics(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_5, tvb, offset, GLOBEX_MDP3_PADDING_5_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_5_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh Tcp Long Qty */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_tcp_long_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_snapshotfull_refresh_tcp_long_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshotfull Refresh Tcp Long Groups */
static unsigned
dissect_globex_mdp3_snapshotfull_refresh_tcp_long_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshotfull_refresh_tcp_long_groups, &item, "Snapshotfull Refresh Tcp Long Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Snapshotfull Refresh Tcp Long Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_snapshotfull_refresh_tcp_long_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshotfull Refresh Tcp Long Group */
static unsigned
dissect_globex_mdp3_snapshotfull_refresh_tcp_long_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_snapshotfull_refresh_tcp_long_group, &item, "Snapshotfull Refresh Tcp Long Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshotfull_refresh_tcp_long_group, &item, "Snapshotfull Refresh Tcp Long Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_optional_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_price_level_unsigned_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_open_close_settl_flag(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh Long Qty */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_long_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trade_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_snapshot_full_refresh_long_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Full Refresh Long Groups */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_long_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_long_groups, &item, "Snapshot Full Refresh Long Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Snapshot Full Refresh Long Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_snapshot_full_refresh_long_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh Long Group */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_long_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_long_group, &item, "Snapshot Full Refresh Long Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_long_group, &item, "Snapshot Full Refresh Long Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_optional_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_price_level_unsigned_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_open_close_settl_flag(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Negotiate */
static unsigned
dissect_globex_mdp3_negotiate(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_hmac_signature(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_access_key_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_uuid(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_request_timestamp(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_session(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_firm(tvb, pinfo, tree, offset);

    return offset;
}

/* Negotiation Reject */
static unsigned
dissect_globex_mdp3_negotiation_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_reason(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_uuid(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_request_timestamp(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_error_codes(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_5, tvb, offset, GLOBEX_MDP3_PADDING_5_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_5_SIZE;

    return offset;
}

/* Negotiation Response */
static unsigned
dissect_globex_mdp3_negotiation_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_uuid(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_request_timestamp(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_secret_key_secure_id_expiration(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_4, tvb, offset, GLOBEX_MDP3_PADDING_4_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_4_SIZE;

    return offset;
}

/* Terminate */
static unsigned
dissect_globex_mdp3_terminate(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_reason(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_uuid(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_request_timestamp(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_error_codes(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_5, tvb, offset, GLOBEX_MDP3_PADDING_5_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_5_SIZE;

    return offset;
}

/* Market Data Request */
static unsigned
dissect_globex_mdp3_market_data_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_md_req_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_subscription_req_type(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_market_data_request_security_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_market_data_request_related_symbol_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Market Data Request Security Groups */
static unsigned
dissect_globex_mdp3_market_data_request_security_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_market_data_request_security_groups, &item, "Market Data Request Security Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Market Data Request Security Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_market_data_request_security_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Market Data Request Security Group */
static unsigned
dissect_globex_mdp3_market_data_request_security_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_market_data_request_security_group, &item, "Market Data Request Security Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_market_data_request_security_group, &item, "Market Data Request Security Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_security_group(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Market Data Request Related Symbol Groups */
static unsigned
dissect_globex_mdp3_market_data_request_related_symbol_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_market_data_request_related_symbol_groups, &item, "Market Data Request Related Symbol Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Market Data Request Related Symbol Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_market_data_request_related_symbol_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Market Data Request Related Symbol Group */
static unsigned
dissect_globex_mdp3_market_data_request_related_symbol_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_market_data_request_related_symbol_group, &item, "Market Data Request Related Symbol Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_market_data_request_related_symbol_group, &item, "Market Data Request Related Symbol Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Request Ack */
static unsigned
dissect_globex_mdp3_request_ack(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_md_req_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_subscription_req_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_req_id_status(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_request_ack_security_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_request_ack_related_symbol_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Request Ack Security Groups */
static unsigned
dissect_globex_mdp3_request_ack_security_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_request_ack_security_groups, &item, "Request Ack Security Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Request Ack Security Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_request_ack_security_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Request Ack Security Group */
static unsigned
dissect_globex_mdp3_request_ack_security_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_request_ack_security_group, &item, "Request Ack Security Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_request_ack_security_group, &item, "Request Ack Security Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_security_group(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Request Ack Related Symbol Groups */
static unsigned
dissect_globex_mdp3_request_ack_related_symbol_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_request_ack_related_symbol_groups, &item, "Request Ack Related Symbol Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Request Ack Related Symbol Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_request_ack_related_symbol_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Request Ack Related Symbol Group */
static unsigned
dissect_globex_mdp3_request_ack_related_symbol_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_request_ack_related_symbol_group, &item, "Request Ack Related Symbol Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_request_ack_related_symbol_group, &item, "Request Ack Related Symbol Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Request Reject */
static unsigned
dissect_globex_mdp3_request_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_md_req_id_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_req_rej_reason(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_session_text(tvb, pinfo, tree, offset);

    return offset;
}

/* Security List Request */
static unsigned
dissect_globex_mdp3_security_list_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_md_req_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_subscription_req_type(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_security_list_request_security_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_security_list_request_related_symbol_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Security List Request Security Groups */
static unsigned
dissect_globex_mdp3_security_list_request_security_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_security_list_request_security_groups, &item, "Security List Request Security Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Security List Request Security Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_security_list_request_security_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Security List Request Security Group */
static unsigned
dissect_globex_mdp3_security_list_request_security_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_security_list_request_security_group, &item, "Security List Request Security Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_security_list_request_security_group, &item, "Security List Request Security Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_security_group(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Security List Request Related Symbol Groups */
static unsigned
dissect_globex_mdp3_security_list_request_related_symbol_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_security_list_request_related_symbol_groups, &item, "Security List Request Related Symbol Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Security List Request Related Symbol Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_security_list_request_related_symbol_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Security List Request Related Symbol Group */
static unsigned
dissect_globex_mdp3_security_list_request_related_symbol_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_security_list_request_related_symbol_group, &item, "Security List Request Related Symbol Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_security_list_request_related_symbol_group, &item, "Security List Request Related Symbol Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Security Status Request */
static unsigned
dissect_globex_mdp3_security_status_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_md_req_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_subscription_req_type(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_security_status_request_security_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_security_status_request_related_symbol_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Security Status Request Security Groups */
static unsigned
dissect_globex_mdp3_security_status_request_security_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_security_status_request_security_groups, &item, "Security Status Request Security Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Security Status Request Security Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_security_status_request_security_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Security Status Request Security Group */
static unsigned
dissect_globex_mdp3_security_status_request_security_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_security_status_request_security_group, &item, "Security Status Request Security Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_security_status_request_security_group, &item, "Security Status Request Security Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_security_group(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Security Status Request Related Symbol Groups */
static unsigned
dissect_globex_mdp3_security_status_request_related_symbol_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_security_status_request_related_symbol_groups, &item, "Security Status Request Related Symbol Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Security Status Request Related Symbol Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_security_status_request_related_symbol_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Security Status Request Related Symbol Group */
static unsigned
dissect_globex_mdp3_security_status_request_related_symbol_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_security_status_request_related_symbol_group, &item, "Security Status Request Related Symbol Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_security_status_request_related_symbol_group, &item, "Security Status Request Related Symbol Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Client Technical Header */
static unsigned
dissect_globex_mdp3_client_technical_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_client_technical_header, &item, "Client Technical Header");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_encoding_type(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_message_sequence_number(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_tcp_sending_time(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Server Technical Header */
static unsigned
dissect_globex_mdp3_server_technical_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_server_technical_header, &item, "Server Technical Header");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_encoding_type(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_message_sequence_number(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_tcp_sending_time(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mktdata Message */
static unsigned
dissect_globex_mdp3_mktdata_v112(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_globex_mdp3_mktdata_payload_v112(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* Md Instrument Definition Repo V112 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_repo_v112(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_financial_instrument_full_name(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_party_role_clearing_org(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_start_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_end_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_termination_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_repo_sub_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_money_or_par(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_no_of_substitutions(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_quote_method(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_risk_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_term_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_repo_underlyings_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_repo_related_instruments_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Fx V112 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_fx_v112(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_quote_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_precision(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_financial_instrument_full_name(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_fx_currency_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_intervening_days(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_fx_benchmark_rate_fix(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_rate_source(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_fix_rate_local_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_fix_rate_local_time_zone(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_quote_life(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_discretion_offset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settlement_locale(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_fx_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_trading_sessions_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Mktdata Message */
static unsigned
dissect_globex_mdp3_mktdata_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_globex_mdp3_mktdata_payload_v111(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* Md Incremental Refresh Trade Summary V111 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_trade_summary_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_groups_v111(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_order_id_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Trade Summary Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_summary_groups_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_groups_v111, &item, "Incremental Refresh Trade Summary Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Trade Summary Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_trade_summary_group_v111(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Trade Summary Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_summary_group_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_group_v111, &item, "Incremental Refresh Trade Summary Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_group_v111, &item, "Incremental Refresh Trade Summary Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_short(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_aggressor_side(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_trade_entry_id(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Instrument Definition Future V111 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_future_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_decay_quantity(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_decay_start_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_original_contract_size(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_contract_multiplier(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_contract_multiplier_unit(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_flow_schedule_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v111(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Inst Attrib Groups */
static unsigned
dissect_globex_mdp3_inst_attrib_groups_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_inst_attrib_groups_v111, &item, "Inst Attrib Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Inst Attrib Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_inst_attrib_group_v111(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Inst Attrib Group */
static unsigned
dissect_globex_mdp3_inst_attrib_group_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_inst_attrib_group_v111, &item, "Inst Attrib Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_inst_attrib_group_v111, &item, "Inst Attrib Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_inst_attrib_value_v111(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Instrument Definition Option V111 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_option_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_put_or_call(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_strike_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_strike_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_cab_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_optional_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tick_rule(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v111(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_option_underlyings_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_option_related_instruments_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Spread V111 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_spread_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_optional_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_ratio(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tick_rule(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_quote_method(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_risk_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_financial_instrument_full_name(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v111(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Fixed Income V111 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_fixed_income_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_optional_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_issue_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_dated_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_maturity_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_coupon_rate(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_par_value(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_coupon_frequency_unit(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_coupon_frequency_period(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_coupon_day_count(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_country_of_issue(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_issuer(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_financial_instrument_full_name(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_alt_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_alt_id_source(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_quote_method(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_party_role_clearing_org(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_risk_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v111(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Repo V111 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_repo_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_financial_instrument_full_name(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_party_role_clearing_org(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_start_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_end_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_termination_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_repo_sub_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_money_or_par(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_no_of_substitutions(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_quote_method(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_risk_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_term_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v111(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_repo_underlyings_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_repo_related_instruments_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Mktdata Message */
static unsigned
dissect_globex_mdp3_mktdata_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_globex_mdp3_mktdata_payload_v110(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* Md Incremental Refresh Trade Summary V110 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_trade_summary_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_groups_v111(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_order_id_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Future V110 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_future_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_decay_quantity(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_decay_start_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_original_contract_size(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_contract_multiplier(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_contract_multiplier_unit(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_flow_schedule_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v111(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Option V110 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_option_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_put_or_call(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_strike_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_strike_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_cab_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_optional_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tick_rule(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v111(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_option_underlyings_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_option_related_instruments_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Spread V110 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_spread_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_optional_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_ratio(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tick_rule(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_quote_method(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_risk_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_financial_instrument_full_name(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v111(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Fixed Income V110 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_fixed_income_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_optional_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_issue_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_dated_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_maturity_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_coupon_rate(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_par_value(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_coupon_frequency_unit(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_coupon_frequency_period(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_coupon_day_count(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_country_of_issue(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_issuer(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_financial_instrument_full_name(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_alt_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_alt_id_source(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_quote_method(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_party_role_clearing_org(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_risk_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v111(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Repo V110 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_repo_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_financial_instrument_full_name(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_party_role_clearing_org(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_start_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_end_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_termination_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_repo_sub_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_money_or_par(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_no_of_substitutions(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_quote_method(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_risk_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_set(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_instrument_guid(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v111(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_repo_underlyings_groups_v110(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_repo_related_instruments_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Repo Underlyings Groups */
static unsigned
dissect_globex_mdp3_repo_underlyings_groups_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_repo_underlyings_groups_v110, &item, "Repo Underlyings Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Repo Underlyings Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_repo_underlyings_group_v110(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Repo Underlyings Group */
static unsigned
dissect_globex_mdp3_repo_underlyings_group_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_repo_underlyings_group_v110, &item, "Repo Underlyings Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_repo_underlyings_group_v110, &item, "Repo Underlyings Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_underlying_symbol(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_security_id_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_security_alt_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_security_alt_id_source(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_financial_instrument_full_name(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_security_type(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_country_of_issue(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_issuer(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_max_life_time(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_underlying_min_days_to_maturity(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mktdata Message */
static unsigned
dissect_globex_mdp3_mktdata_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_globex_mdp3_mktdata_payload_v19(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* Admin Logout V19 */
static unsigned
dissect_globex_mdp3_admin_logout_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_text(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Future Legacy */
static unsigned
dissect_globex_mdp3_md_instrument_definition_future_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_decay_quantity(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_decay_start_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_original_contract_size(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_contract_multiplier(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_contract_multiplier_unit(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_flow_schedule_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v19(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Inst Attrib Groups */
static unsigned
dissect_globex_mdp3_inst_attrib_groups_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_inst_attrib_groups_v19, &item, "Inst Attrib Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Inst Attrib Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_inst_attrib_group_v19(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Inst Attrib Group */
static unsigned
dissect_globex_mdp3_inst_attrib_group_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_inst_attrib_group_v19, &item, "Inst Attrib Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_inst_attrib_group_v19, &item, "Inst Attrib Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_inst_attrib_value_v19(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Instrument Definition Spread Legacy */
static unsigned
dissect_globex_mdp3_md_instrument_definition_spread_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_ratio_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tick_rule(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v19(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_legacy_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Legacy Legs Groups */
static unsigned
dissect_globex_mdp3_legacy_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_legacy_legs_groups, &item, "Legacy Legs Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Legacy Legs Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_legacy_legs_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Legacy Legs Group */
static unsigned
dissect_globex_mdp3_legacy_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_legacy_legs_group, &item, "Legacy Legs Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_legacy_legs_group, &item, "Legacy Legs Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_leg_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_leg_side(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_leg_ratio_qty(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_leg_price_v19(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_leg_option_delta(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Book Legacy */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_book_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_book_legacy_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_incremental_refresh_book_order_id_groups_v19(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Book Legacy Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_book_legacy_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_legacy_groups, &item, "Incremental Refresh Book Legacy Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Book Legacy Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_book_legacy_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Book Legacy Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_book_legacy_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_legacy_group, &item, "Incremental Refresh Book Legacy Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_legacy_group, &item, "Incremental Refresh Book Legacy Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_short_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_price_level(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_book(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_5, tvb, offset, GLOBEX_MDP3_PADDING_5_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_5_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Book Order Id Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_book_order_id_groups_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_order_id_groups_v19, &item, "Incremental Refresh Book Order Id Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size_8_byte(tvb, pinfo, group, offset);

    /* Incremental Refresh Book Order Id Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 7);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_book_order_id_group_v19(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Book Order Id Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_book_order_id_group_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_order_id_group_v19, &item, "Incremental Refresh Book Order Id Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_order_id_group_v19, &item, "Incremental Refresh Book Order Id Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_order_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_order_priority_v19(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_display_qty_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_reference_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_order_update_action(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Daily Statistics Legacy */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_daily_statistics_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_daily_statistics_legacy_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Daily Statistics Legacy Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_daily_statistics_legacy_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_daily_statistics_legacy_groups, &item, "Incremental Refresh Daily Statistics Legacy Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Daily Statistics Legacy Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_daily_statistics_legacy_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Daily Statistics Legacy Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_daily_statistics_legacy_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_daily_statistics_legacy_group, &item, "Incremental Refresh Daily Statistics Legacy Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_daily_statistics_legacy_group, &item, "Incremental Refresh Daily Statistics Legacy Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_short_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_daily_statistics(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_7, tvb, offset, GLOBEX_MDP3_PADDING_7_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_7_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Limits Banding Legacy */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_limits_banding_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_limits_banding_legacy_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Limits Banding Legacy Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_limits_banding_legacy_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_limits_banding_legacy_groups, &item, "Incremental Refresh Limits Banding Legacy Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Limits Banding Legacy Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_limits_banding_legacy_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Limits Banding Legacy Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_limits_banding_legacy_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_limits_banding_legacy_group, &item, "Incremental Refresh Limits Banding Legacy Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_limits_banding_legacy_group, &item, "Incremental Refresh Limits Banding Legacy Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_max_price_variation_v19(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Session Statistics Legacy */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_session_statistics_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_session_statistics_legacy_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Session Statistics Legacy Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_session_statistics_legacy_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_session_statistics_legacy_groups, &item, "Incremental Refresh Session Statistics Legacy Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Session Statistics Legacy Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_session_statistics_legacy_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Session Statistics Legacy Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_session_statistics_legacy_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_session_statistics_legacy_group, &item, "Incremental Refresh Session Statistics Legacy Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_session_statistics_legacy_group, &item, "Incremental Refresh Session Statistics Legacy Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_open_close_settl_flag(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_statistics(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_short_optional(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_1, tvb, offset, GLOBEX_MDP3_PADDING_1_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_1_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh Legacy */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trade_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation_v19(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_snapshot_full_refresh_legacy_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Full Refresh Legacy Groups */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_legacy_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_legacy_groups, &item, "Snapshot Full Refresh Legacy Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Snapshot Full Refresh Legacy Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_snapshot_full_refresh_legacy_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh Legacy Group */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_legacy_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_legacy_group, &item, "Snapshot Full Refresh Legacy Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_legacy_group, &item, "Snapshot Full Refresh Legacy Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_short_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_price_level_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_open_close_settl_flag(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Quote Request V19 */
static unsigned
dissect_globex_mdp3_quote_request_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_quote_req_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_3, tvb, offset, GLOBEX_MDP3_PADDING_3_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_3_SIZE;
    offset = dissect_globex_mdp3_related_sym_groups_v19(tvb, pinfo, tree, offset);

    return offset;
}

/* Related Sym Groups */
static unsigned
dissect_globex_mdp3_related_sym_groups_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_related_sym_groups_v19, &item, "Related Sym Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Related Sym Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_related_sym_group_v19(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Related Sym Group */
static unsigned
dissect_globex_mdp3_related_sym_group_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_related_sym_group_v19, &item, "Related Sym Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_related_sym_group_v19, &item, "Related Sym Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_symbol(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_order_qty(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_quote_type(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_side_v19(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Instrument Definition Option Legacy */
static unsigned
dissect_globex_mdp3_md_instrument_definition_option_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_put_or_call(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_strike_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_strike_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_cab_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tick_rule(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v19(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_option_underlyings_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_option_related_instruments_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Incremental Refresh Trade Summary Legacy */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_trade_summary_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_legacy_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_order_id_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Trade Summary Legacy Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_summary_legacy_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_legacy_groups, &item, "Incremental Refresh Trade Summary Legacy Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Trade Summary Legacy Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_trade_summary_legacy_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Trade Summary Legacy Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_summary_legacy_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_legacy_group, &item, "Incremental Refresh Trade Summary Legacy Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_legacy_group, &item, "Incremental Refresh Trade Summary Legacy Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_short(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_aggressor_side(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_trade_entry_id(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Order Book Legacy */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_order_book_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_order_book_legacy_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Order Book Legacy Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_order_book_legacy_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_order_book_legacy_groups, &item, "Incremental Refresh Order Book Legacy Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Order Book Legacy Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_order_book_legacy_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Order Book Legacy Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_order_book_legacy_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_order_book_legacy_group, &item, "Incremental Refresh Order Book Legacy Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_order_book_legacy_group, &item, "Incremental Refresh Order Book Legacy Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_order_id_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_order_priority_v19(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_px_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_display_qty_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_book(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_6, tvb, offset, GLOBEX_MDP3_PADDING_6_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_6_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh Order Book Legacy */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_order_book_legacy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_no_chunks(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_current_chunk(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_snapshot_full_refresh_order_book_legacy_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Full Refresh Order Book Legacy Groups */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_order_book_legacy_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_order_book_legacy_groups, &item, "Snapshot Full Refresh Order Book Legacy Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Snapshot Full Refresh Order Book Legacy Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_snapshot_full_refresh_order_book_legacy_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh Order Book Legacy Group */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_order_book_legacy_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_order_book_legacy_group, &item, "Snapshot Full Refresh Order Book Legacy Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_order_book_legacy_group, &item, "Snapshot Full Refresh Order Book Legacy Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_order_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_order_priority_v19(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_display_qty(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_book(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Book V19 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_book_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_book_groups_v19(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_incremental_refresh_book_order_id_groups_v19(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Book Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_book_groups_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_groups_v19, &item, "Incremental Refresh Book Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Book Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_book_group_v19(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Book Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_book_group_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_group_v19, &item, "Incremental Refresh Book Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_group_v19, &item, "Incremental Refresh Book Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_optional_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_short_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_price_level(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_book(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_5, tvb, offset, GLOBEX_MDP3_PADDING_5_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_5_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Order Book V19 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_order_book_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_order_book_groups_v19(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Order Book Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_order_book_groups_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_order_book_groups_v19, &item, "Incremental Refresh Order Book Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Order Book Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_order_book_group_v19(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Order Book Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_order_book_group_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_order_book_group_v19, &item, "Incremental Refresh Order Book Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_order_book_group_v19, &item, "Incremental Refresh Order Book Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_order_id_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_order_priority_v19(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_px_optional_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_display_qty_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_book(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_6, tvb, offset, GLOBEX_MDP3_PADDING_6_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_6_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Trade Summary V19 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_trade_summary_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_groups_v111(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_order_id_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Incremental Refresh Limits Banding V19 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_limits_banding_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_limits_banding_groups_v19(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Limits Banding Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_limits_banding_groups_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_limits_banding_groups_v19, &item, "Incremental Refresh Limits Banding Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Limits Banding Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_limits_banding_group_v19(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Limits Banding Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_limits_banding_group_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_limits_banding_group_v19, &item, "Incremental Refresh Limits Banding Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_limits_banding_group_v19, &item, "Incremental Refresh Limits Banding Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_high_limit_price_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_low_limit_price_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_max_price_variation_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh V19 */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trade_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation_ex(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_snapshot_full_refresh_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Full Refresh Order Book V19 */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_order_book_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_no_chunks(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_current_chunk(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_snapshot_full_refresh_order_book_groups_v19(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Full Refresh Order Book Groups */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_order_book_groups_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_order_book_groups_v19, &item, "Snapshot Full Refresh Order Book Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Snapshot Full Refresh Order Book Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_snapshot_full_refresh_order_book_group_v19(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh Order Book Group */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_order_book_group_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_order_book_group_v19, &item, "Snapshot Full Refresh Order Book Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_order_book_group_v19, &item, "Snapshot Full Refresh Order Book Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_order_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_order_priority_v19(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_px_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_display_qty(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_book(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Instrument Definition Future V19 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_future_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_decay_quantity(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_decay_start_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_original_contract_size(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_contract_multiplier(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_contract_multiplier_unit(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_flow_schedule_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v19(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Option V19 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_option_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_put_or_call(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_strike_price_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_strike_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_cab_price_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_optional_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tick_rule(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v19(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_option_underlyings_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_option_related_instruments_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Spread V19 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_spread_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_optional_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_ratio_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tick_rule(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation_ex(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v19(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_legs_groups_v19(tvb, pinfo, tree, offset);

    return offset;
}

/* Legs Groups */
static unsigned
dissect_globex_mdp3_legs_groups_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_legs_groups_v19, &item, "Legs Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Legs Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_legs_group_v19(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Legs Group */
static unsigned
dissect_globex_mdp3_legs_group_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_legs_group_v19, &item, "Legs Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_legs_group_v19, &item, "Legs Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_leg_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_leg_side(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_leg_ratio_qty(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_leg_price_ex(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_leg_option_delta(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mktdata Message */
static unsigned
dissect_globex_mdp3_mktdata_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_globex_mdp3_mktdata_payload_v18(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* Admin Logout V18 */
static unsigned
dissect_globex_mdp3_admin_logout_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_text(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Future V18 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_future_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type_v18(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_decay_quantity(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_decay_start_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_original_contract_size(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_contract_multiplier(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_contract_multiplier_unit(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_flow_schedule_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v18(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Inst Attrib Groups */
static unsigned
dissect_globex_mdp3_inst_attrib_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_inst_attrib_groups_v18, &item, "Inst Attrib Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Inst Attrib Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_inst_attrib_group_v18(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Inst Attrib Group */
static unsigned
dissect_globex_mdp3_inst_attrib_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_inst_attrib_group_v18, &item, "Inst Attrib Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_inst_attrib_group_v18, &item, "Inst Attrib Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_inst_attrib_value_v18(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Instrument Definition Spread V18 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_spread_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_ratio_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tick_rule(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type_v18(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v18(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_legacy_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Incremental Refresh Book V18 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_book_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_book_groups_v18(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_incremental_refresh_book_order_id_groups_v19(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Book Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_book_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_groups_v18, &item, "Incremental Refresh Book Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Book Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_book_group_v18(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Book Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_book_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_group_v18, &item, "Incremental Refresh Book Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_book_group_v18, &item, "Incremental Refresh Book Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_optional_v18(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders_v18(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_price_level(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_book(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_5, tvb, offset, GLOBEX_MDP3_PADDING_5_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_5_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Daily Statistics V18 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_daily_statistics_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_daily_statistics_groups_v18(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Daily Statistics Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_daily_statistics_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_daily_statistics_groups_v18, &item, "Incremental Refresh Daily Statistics Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Daily Statistics Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_daily_statistics_group_v18(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Daily Statistics Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_daily_statistics_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_daily_statistics_group_v18, &item, "Incremental Refresh Daily Statistics Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_daily_statistics_group_v18, &item, "Incremental Refresh Daily Statistics Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_optional_v18(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_settl_price_type_v18(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_daily_statistics(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_7, tvb, offset, GLOBEX_MDP3_PADDING_7_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_7_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Limits Banding */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_limits_banding_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_limits_banding_groups_v18(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Limits Banding Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_limits_banding_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_limits_banding_groups_v18, &item, "Incremental Refresh Limits Banding Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Limits Banding Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_limits_banding_group_v18(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Limits Banding Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_limits_banding_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_limits_banding_group_v18, &item, "Incremental Refresh Limits Banding Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_limits_banding_group_v18, &item, "Incremental Refresh Limits Banding Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_max_price_variation_v19(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Session Statistics V18 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_session_statistics_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_session_statistics_groups_v18(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Session Statistics Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_session_statistics_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_session_statistics_groups_v18, &item, "Incremental Refresh Session Statistics Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Session Statistics Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_session_statistics_group_v18(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Session Statistics Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_session_statistics_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_session_statistics_group_v18, &item, "Incremental Refresh Session Statistics Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_session_statistics_group_v18, &item, "Incremental Refresh Session Statistics Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_open_close_settl_flag(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_statistics(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_optional_v18(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_1, tvb, offset, GLOBEX_MDP3_PADDING_1_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_1_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Trade */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_trade(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_trade_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Trade Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_groups, &item, "Incremental Refresh Trade Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Trade Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_trade_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Trade Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_group, &item, "Incremental Refresh Trade Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_group, &item, "Incremental Refresh Trade Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_v18(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders_v18(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_trade_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_aggressor_side(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Volume V18 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_volume_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_volume_groups_v18(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Volume Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_volume_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_volume_groups_v18, &item, "Incremental Refresh Volume Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Volume Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_volume_group_v18(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Volume Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_volume_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_volume_group_v18, &item, "Incremental Refresh Volume Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_volume_group_v18, &item, "Incremental Refresh Volume Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_size_v18(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_3, tvb, offset, GLOBEX_MDP3_PADDING_3_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_3_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh V18 */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trade_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation_v19(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_snapshot_full_refresh_groups_v18(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Full Refresh Groups */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_groups_v18, &item, "Snapshot Full Refresh Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Snapshot Full Refresh Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_snapshot_full_refresh_group_v18(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh Group */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_group_v18, &item, "Snapshot Full Refresh Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_group_v18, &item, "Snapshot Full Refresh Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_optional_v18(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders_v18(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_price_level_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_open_close_settl_flag(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_settl_price_type_v18(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Quote Request V18 */
static unsigned
dissect_globex_mdp3_quote_request_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_quote_req_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_3, tvb, offset, GLOBEX_MDP3_PADDING_3_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_3_SIZE;
    offset = dissect_globex_mdp3_related_sym_groups_v19(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Option V18 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_option_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_put_or_call(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_strike_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_strike_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_cab_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tick_rule(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type_v18(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v18(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_option_underlyings_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_option_related_instruments_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Incremental Refresh Trade Summary V18 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_trade_summary_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_groups_v18(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_order_id_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Trade Summary Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_summary_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_groups_v18, &item, "Incremental Refresh Trade Summary Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Trade Summary Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_trade_summary_group_v18(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Trade Summary Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_summary_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_group_v18, &item, "Incremental Refresh Trade Summary Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_group_v18, &item, "Incremental Refresh Trade Summary Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_v18(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders_v18(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_aggressor_side(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_trade_entry_id(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Order Book V18 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_order_book_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_order_book_groups_v18(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Order Book Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_order_book_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_order_book_groups_v18, &item, "Incremental Refresh Order Book Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Order Book Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_order_book_group_v18(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Order Book Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_order_book_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_order_book_group_v18, &item, "Incremental Refresh Order Book Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_order_book_group_v18, &item, "Incremental Refresh Order Book Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_order_id_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_order_priority_v19(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_px_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_display_qty_optional(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_book(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_6, tvb, offset, GLOBEX_MDP3_PADDING_6_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_6_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh Order Book V18 */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_order_book_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_no_chunks(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_current_chunk(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_snapshot_full_refresh_order_book_groups_v18(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Full Refresh Order Book Groups */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_order_book_groups_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_order_book_groups_v18, &item, "Snapshot Full Refresh Order Book Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Snapshot Full Refresh Order Book Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_snapshot_full_refresh_order_book_group_v18(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Full Refresh Order Book Group */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_order_book_group_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_order_book_group_v18, &item, "Snapshot Full Refresh Order Book Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_snapshot_full_refresh_order_book_group_v18, &item, "Snapshot Full Refresh Order Book Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_order_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_order_priority_v19(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_display_qty(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_book(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mktdata Message */
static unsigned
dissect_globex_mdp3_mktdata_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_globex_mdp3_mktdata_payload_v16(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* Admin Logout V16 */
static unsigned
dissect_globex_mdp3_admin_logout_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_text(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Future V16 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_future_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type_v18(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_decay_quantity(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_decay_start_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_original_contract_size(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_contract_multiplier(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_contract_multiplier_unit(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_flow_schedule_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v18(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Spread V16 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_spread_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_ratio_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tick_rule(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type_v18(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v18(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_legacy_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Incremental Refresh Book V16 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_book_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_book_groups_v18(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Incremental Refresh Daily Statistics V16 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_daily_statistics_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_daily_statistics_groups_v18(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Incremental Refresh Session Statistics V16 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_session_statistics_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_session_statistics_groups_v16(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Session Statistics Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_session_statistics_groups_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_session_statistics_groups_v16, &item, "Incremental Refresh Session Statistics Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Session Statistics Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_session_statistics_group_v16(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Session Statistics Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_session_statistics_group_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_session_statistics_group_v16, &item, "Incremental Refresh Session Statistics Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_session_statistics_group_v16, &item, "Incremental Refresh Session Statistics Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_open_close_settl_flag(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_type_statistics(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_5, tvb, offset, GLOBEX_MDP3_PADDING_5_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_5_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Md Incremental Refresh Volume V16 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_volume_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_volume_groups_v18(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Full Refresh V16 */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trade_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation_v19(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_snapshot_full_refresh_groups_v18(tvb, pinfo, tree, offset);

    return offset;
}

/* Quote Request V16 */
static unsigned
dissect_globex_mdp3_quote_request_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_quote_req_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_3, tvb, offset, GLOBEX_MDP3_PADDING_3_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_3_SIZE;
    offset = dissect_globex_mdp3_related_sym_groups_v19(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Option V16 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_option_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_put_or_call(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_strike_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_strike_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_cab_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tick_rule(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type_v18(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_date(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v18(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_option_underlyings_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Incremental Refresh Trade Summary V16 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_trade_summary_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_groups_v16(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_order_id_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Incremental Refresh Trade Summary Groups */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_summary_groups_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_groups_v16, &item, "Incremental Refresh Trade Summary Groups");
    }

    unsigned start = offset;

    offset = dissect_globex_mdp3_group_size(tvb, pinfo, group, offset);

    /* Incremental Refresh Trade Summary Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_uint8(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_globex_mdp3_incremental_refresh_trade_summary_group_v16(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Incremental Refresh Trade Summary Group */
static unsigned
dissect_globex_mdp3_incremental_refresh_trade_summary_group_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (globex_mdp3_show_structs) {
        group = globex_mdp3_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_group_v16, &item, "Incremental Refresh Trade Summary Group %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_globex_mdp3_incremental_refresh_trade_summary_group_v16, &item, "Incremental Refresh Trade Summary Group");
    }

    unsigned start = offset;

    offset = parse_globex_mdp3_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_entry_size_v18(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_number_of_orders_v18(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_aggressor_side(tvb, pinfo, group, offset);
    offset = parse_globex_mdp3_md_update_action(tvb, pinfo, group, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(group, hf_globex_mdp3_padding_6, tvb, offset, GLOBEX_MDP3_PADDING_6_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_6_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mktdata Message */
static unsigned
dissect_globex_mdp3_mktdata_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_globex_mdp3_mktdata_payload_v15(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* Admin Logout V15 */
static unsigned
dissect_globex_mdp3_admin_logout_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_text(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Future V15 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_future_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type_v18(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_decay_quantity(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_decay_start_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_original_contract_size(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_contract_multiplier(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_contract_multiplier_unit(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_flow_schedule_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v18(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Spread V15 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_spread_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_ratio_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tick_rule(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type_v18(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v18(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_legacy_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Incremental Refresh Book V15 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_book_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_book_groups_v18(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Incremental Refresh Daily Statistics V15 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_daily_statistics_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_daily_statistics_groups_v18(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Incremental Refresh Session Statistics V15 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_session_statistics_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_session_statistics_groups_v16(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Incremental Refresh Volume V15 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_volume_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_volume_groups_v18(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Full Refresh V15 */
static unsigned
dissect_globex_mdp3_snapshot_full_refresh_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_rpt_seq(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trade_date(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_price_variation_v19(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_snapshot_full_refresh_groups_v18(tvb, pinfo, tree, offset);

    return offset;
}

/* Quote Request V15 */
static unsigned
dissect_globex_mdp3_quote_request_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_quote_req_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_3, tvb, offset, GLOBEX_MDP3_PADDING_3_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_3_SIZE;
    offset = dissect_globex_mdp3_related_sym_groups_v19(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Instrument Definition Option V15 */
static unsigned
dissect_globex_mdp3_md_instrument_definition_option_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tot_num_reports_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_update_action(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_md_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_appl_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_market_segment_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_underlying_product(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_exchange(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_group(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_asset(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_symbol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_id(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_security_type(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_put_or_call(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_maturity_month_year(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_strike_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_strike_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_currency(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_cab_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_algorithm(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_max_trade_vol(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_optional(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_min_price_increment_amount_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_display_factor_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_tick_rule(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_main_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_sub_fraction(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_price_display_format(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_unit_of_measure_qty_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_trading_reference_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_settl_price_type_v18(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_cleared_volume(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_open_interest_qty(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_low_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_high_limit_price_v19(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_user_defined_instrument(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_events_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_feed_types_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_inst_attrib_groups_v18(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_lot_type_rules_groups(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_option_underlyings_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Md Incremental Refresh Trade Summary V15 */
static unsigned
dissect_globex_mdp3_md_incremental_refresh_trade_summary_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_globex_mdp3_transact_time(tvb, pinfo, tree, offset);
    offset = parse_globex_mdp3_match_event_indicator(tvb, pinfo, tree, offset);
    if (globex_mdp3_show_padding) { proto_tree_add_item(tree, hf_globex_mdp3_padding_2, tvb, offset, GLOBEX_MDP3_PADDING_2_SIZE, ENC_NA); } offset += GLOBEX_MDP3_PADDING_2_SIZE;
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_groups_v16(tvb, pinfo, tree, offset);
    offset = dissect_globex_mdp3_incremental_refresh_trade_summary_order_id_groups(tvb, pinfo, tree, offset);

    return offset;
}

/*
 * Globex Mdp3 Parse Trees, a dispatch per distinct branch definition
 */

static const value_string globex_mdp3_udp_packet_messages[] = {
    { GLOBEX_MDP3_SCHEMA_ID_MKTDATA, "Mktdata Message" },
    { GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT, "Mdpsessionmgmt Message" },
    { 0, NULL }
};

/* Payload: dispatch on schema_id */
static unsigned
dissect_globex_mdp3_udp_packet_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id)
{
    switch (schema_id) {
    case GLOBEX_MDP3_SCHEMA_ID_MKTDATA:
        return dissect_globex_mdp3_mktdata(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT:
        return dissect_globex_mdp3_mdpsessionmgmt(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_udp_packet_messages_v112[] = {
    { GLOBEX_MDP3_SCHEMA_ID_MKTDATA, "Mktdata Message" },
    { GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT, "Mdpsessionmgmt Message" },
    { 0, NULL }
};

/* Payload: dispatch on schema_id */
static unsigned
dissect_globex_mdp3_udp_packet_payload_v112(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id)
{
    switch (schema_id) {
    case GLOBEX_MDP3_SCHEMA_ID_MKTDATA:
        return dissect_globex_mdp3_mktdata_v112(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT:
        return dissect_globex_mdp3_mdpsessionmgmt(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_udp_packet_messages_v111[] = {
    { GLOBEX_MDP3_SCHEMA_ID_MKTDATA, "Mktdata Message" },
    { GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT, "Mdpsessionmgmt Message" },
    { 0, NULL }
};

/* Payload: dispatch on schema_id */
static unsigned
dissect_globex_mdp3_udp_packet_payload_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id)
{
    switch (schema_id) {
    case GLOBEX_MDP3_SCHEMA_ID_MKTDATA:
        return dissect_globex_mdp3_mktdata_v111(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT:
        return dissect_globex_mdp3_mdpsessionmgmt(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_udp_packet_messages_v110[] = {
    { GLOBEX_MDP3_SCHEMA_ID_MKTDATA, "Mktdata Message" },
    { GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT, "Mdpsessionmgmt Message" },
    { 0, NULL }
};

/* Payload: dispatch on schema_id */
static unsigned
dissect_globex_mdp3_udp_packet_payload_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id)
{
    switch (schema_id) {
    case GLOBEX_MDP3_SCHEMA_ID_MKTDATA:
        return dissect_globex_mdp3_mktdata_v110(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT:
        return dissect_globex_mdp3_mdpsessionmgmt(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_udp_packet_messages_v19[] = {
    { GLOBEX_MDP3_SCHEMA_ID_MKTDATA, "Mktdata Message" },
    { GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT, "Mdpsessionmgmt Message" },
    { 0, NULL }
};

/* Payload: dispatch on schema_id */
static unsigned
dissect_globex_mdp3_udp_packet_payload_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id)
{
    switch (schema_id) {
    case GLOBEX_MDP3_SCHEMA_ID_MKTDATA:
        return dissect_globex_mdp3_mktdata_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT:
        return dissect_globex_mdp3_mdpsessionmgmt(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_udp_packet_messages_v18[] = {
    { GLOBEX_MDP3_SCHEMA_ID_MKTDATA, "Mktdata Message" },
    { GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT, "Mdpsessionmgmt Message" },
    { 0, NULL }
};

/* Payload: dispatch on schema_id */
static unsigned
dissect_globex_mdp3_udp_packet_payload_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id)
{
    switch (schema_id) {
    case GLOBEX_MDP3_SCHEMA_ID_MKTDATA:
        return dissect_globex_mdp3_mktdata_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT:
        return dissect_globex_mdp3_mdpsessionmgmt(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_udp_packet_messages_v16[] = {
    { GLOBEX_MDP3_SCHEMA_ID_MKTDATA, "Mktdata Message" },
    { GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT, "Mdpsessionmgmt Message" },
    { 0, NULL }
};

/* Payload: dispatch on schema_id */
static unsigned
dissect_globex_mdp3_udp_packet_payload_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id)
{
    switch (schema_id) {
    case GLOBEX_MDP3_SCHEMA_ID_MKTDATA:
        return dissect_globex_mdp3_mktdata_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT:
        return dissect_globex_mdp3_mdpsessionmgmt(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_udp_packet_messages_v15[] = {
    { GLOBEX_MDP3_SCHEMA_ID_MKTDATA, "Mktdata Message" },
    { GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT, "Mdpsessionmgmt Message" },
    { 0, NULL }
};

/* Payload: dispatch on schema_id */
static unsigned
dissect_globex_mdp3_udp_packet_payload_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id)
{
    switch (schema_id) {
    case GLOBEX_MDP3_SCHEMA_ID_MKTDATA:
        return dissect_globex_mdp3_mktdata_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT:
        return dissect_globex_mdp3_mdpsessionmgmt(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_mktdata_payload_messages[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK, "Md Incremental Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY, "Md Incremental Refresh Trade Summary" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK, "Snapshot Full Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD, "Md Instrument Definition Spread" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME, "Md Instrument Definition Fixed Income" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO, "Md Instrument Definition Repo" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS, "Snapshot Refresh Top Orders" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP, "Security Status Workup" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP, "Snapshot Full Refresh Tcp" },
    { GLOBEX_MDP3_TEMPLATE_ID_COLLATERAL_MARKET_VALUE, "Collateral Market Value" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FX, "Md Instrument Definition Fx" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LONG_QTY, "Md Incremental Refresh Book Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LONG_QTY, "Md Incremental Refresh Trade Summary Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME_LONG_QTY, "Md Incremental Refresh Volume Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LONG_QTY, "Md Incremental Refresh Session Statistics Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP_LONG_QTY, "Snapshot Full Refresh Tcp Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LONG_QTY, "Snapshot Full Refresh Long Qty" },
    { 0, NULL }
};

/* Mktdata Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_mktdata_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return dissect_globex_mdp3_channel_reset(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
        return offset;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return dissect_globex_mdp3_admin_login(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return dissect_globex_mdp3_admin_logout(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return dissect_globex_mdp3_security_status(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return dissect_globex_mdp3_md_incremental_refresh_volume(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_globex_mdp3_quote_request(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_order_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH:
        return dissect_globex_mdp3_snapshot_full_refresh(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_snapshot_full_refresh_order_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE:
        return dissect_globex_mdp3_md_instrument_definition_future(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION:
        return dissect_globex_mdp3_md_instrument_definition_option(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD:
        return dissect_globex_mdp3_md_instrument_definition_spread(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME:
        return dissect_globex_mdp3_md_instrument_definition_fixed_income(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO:
        return dissect_globex_mdp3_md_instrument_definition_repo(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS:
        return dissect_globex_mdp3_snapshot_refresh_top_orders(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP:
        return dissect_globex_mdp3_security_status_workup(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP:
        return dissect_globex_mdp3_snapshot_full_refresh_tcp(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_COLLATERAL_MARKET_VALUE:
        return dissect_globex_mdp3_collateral_market_value(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FX:
        return dissect_globex_mdp3_md_instrument_definition_fx(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LONG_QTY:
        return dissect_globex_mdp3_md_incremental_refresh_book_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LONG_QTY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME_LONG_QTY:
        return dissect_globex_mdp3_md_incremental_refresh_volume_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LONG_QTY:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP_LONG_QTY:
        return dissect_globex_mdp3_snapshot_full_refresh_tcp_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LONG_QTY:
        return dissect_globex_mdp3_snapshot_full_refresh_long_qty(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_mktdata_payload_messages_v112[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK, "Md Incremental Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY, "Md Incremental Refresh Trade Summary" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK, "Snapshot Full Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD, "Md Instrument Definition Spread" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME, "Md Instrument Definition Fixed Income" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO, "Md Instrument Definition Repo" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS, "Snapshot Refresh Top Orders" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP, "Security Status Workup" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP, "Snapshot Full Refresh Tcp" },
    { GLOBEX_MDP3_TEMPLATE_ID_COLLATERAL_MARKET_VALUE, "Collateral Market Value" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FX, "Md Instrument Definition Fx" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LONG_QTY, "Md Incremental Refresh Book Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LONG_QTY, "Md Incremental Refresh Trade Summary Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME_LONG_QTY, "Md Incremental Refresh Volume Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LONG_QTY, "Md Incremental Refresh Session Statistics Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP_LONG_QTY, "Snapshot Full Refresh Tcp Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LONG_QTY, "Snapshot Full Refresh Long Qty" },
    { 0, NULL }
};

/* Mktdata Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_mktdata_payload_v112(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return dissect_globex_mdp3_channel_reset(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
        return offset;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return dissect_globex_mdp3_admin_login(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return dissect_globex_mdp3_admin_logout(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return dissect_globex_mdp3_security_status(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return dissect_globex_mdp3_md_incremental_refresh_volume(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_globex_mdp3_quote_request(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_order_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH:
        return dissect_globex_mdp3_snapshot_full_refresh(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_snapshot_full_refresh_order_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE:
        return dissect_globex_mdp3_md_instrument_definition_future(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION:
        return dissect_globex_mdp3_md_instrument_definition_option(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD:
        return dissect_globex_mdp3_md_instrument_definition_spread(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME:
        return dissect_globex_mdp3_md_instrument_definition_fixed_income(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO:
        return dissect_globex_mdp3_md_instrument_definition_repo_v112(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS:
        return dissect_globex_mdp3_snapshot_refresh_top_orders(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP:
        return dissect_globex_mdp3_security_status_workup(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP:
        return dissect_globex_mdp3_snapshot_full_refresh_tcp(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_COLLATERAL_MARKET_VALUE:
        return dissect_globex_mdp3_collateral_market_value(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FX:
        return dissect_globex_mdp3_md_instrument_definition_fx_v112(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LONG_QTY:
        return dissect_globex_mdp3_md_incremental_refresh_book_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LONG_QTY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME_LONG_QTY:
        return dissect_globex_mdp3_md_incremental_refresh_volume_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LONG_QTY:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP_LONG_QTY:
        return dissect_globex_mdp3_snapshot_full_refresh_tcp_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LONG_QTY:
        return dissect_globex_mdp3_snapshot_full_refresh_long_qty(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_mktdata_payload_messages_v111[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK, "Md Incremental Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY, "Md Incremental Refresh Trade Summary" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK, "Snapshot Full Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD, "Md Instrument Definition Spread" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME, "Md Instrument Definition Fixed Income" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO, "Md Instrument Definition Repo" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS, "Snapshot Refresh Top Orders" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP, "Security Status Workup" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP, "Snapshot Full Refresh Tcp" },
    { GLOBEX_MDP3_TEMPLATE_ID_COLLATERAL_MARKET_VALUE, "Collateral Market Value" },
    { 0, NULL }
};

/* Mktdata Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_mktdata_payload_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return dissect_globex_mdp3_channel_reset(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
        return offset;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return dissect_globex_mdp3_admin_login(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return dissect_globex_mdp3_admin_logout(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return dissect_globex_mdp3_security_status(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return dissect_globex_mdp3_md_incremental_refresh_volume(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_globex_mdp3_quote_request(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_order_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_v111(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH:
        return dissect_globex_mdp3_snapshot_full_refresh(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_snapshot_full_refresh_order_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE:
        return dissect_globex_mdp3_md_instrument_definition_future_v111(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION:
        return dissect_globex_mdp3_md_instrument_definition_option_v111(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD:
        return dissect_globex_mdp3_md_instrument_definition_spread_v111(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME:
        return dissect_globex_mdp3_md_instrument_definition_fixed_income_v111(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO:
        return dissect_globex_mdp3_md_instrument_definition_repo_v111(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS:
        return dissect_globex_mdp3_snapshot_refresh_top_orders(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP:
        return dissect_globex_mdp3_security_status_workup(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP:
        return dissect_globex_mdp3_snapshot_full_refresh_tcp(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_COLLATERAL_MARKET_VALUE:
        return dissect_globex_mdp3_collateral_market_value(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_mktdata_payload_messages_v110[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK, "Md Incremental Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY, "Md Incremental Refresh Trade Summary" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK, "Snapshot Full Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD, "Md Instrument Definition Spread" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME, "Md Instrument Definition Fixed Income" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO, "Md Instrument Definition Repo" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS, "Snapshot Refresh Top Orders" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP, "Security Status Workup" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP, "Snapshot Full Refresh Tcp" },
    { 0, NULL }
};

/* Mktdata Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_mktdata_payload_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return dissect_globex_mdp3_channel_reset(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
        return offset;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return dissect_globex_mdp3_admin_login(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return dissect_globex_mdp3_admin_logout(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return dissect_globex_mdp3_security_status(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return dissect_globex_mdp3_md_incremental_refresh_volume(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_globex_mdp3_quote_request(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_order_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_v110(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH:
        return dissect_globex_mdp3_snapshot_full_refresh(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_snapshot_full_refresh_order_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE:
        return dissect_globex_mdp3_md_instrument_definition_future_v110(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION:
        return dissect_globex_mdp3_md_instrument_definition_option_v110(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD:
        return dissect_globex_mdp3_md_instrument_definition_spread_v110(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME:
        return dissect_globex_mdp3_md_instrument_definition_fixed_income_v110(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO:
        return dissect_globex_mdp3_md_instrument_definition_repo_v110(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS:
        return dissect_globex_mdp3_snapshot_refresh_top_orders(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP:
        return dissect_globex_mdp3_security_status_workup(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP:
        return dissect_globex_mdp3_snapshot_full_refresh_tcp(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_mktdata_payload_messages_v19[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY, "Md Instrument Definition Future Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY, "Md Instrument Definition Spread Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY, "Md Incremental Refresh Book Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY, "Md Incremental Refresh Daily Statistics Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY, "Md Incremental Refresh Limits Banding Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY, "Md Incremental Refresh Session Statistics Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY, "Snapshot Full Refresh Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY, "Md Instrument Definition Option Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY, "Md Incremental Refresh Trade Summary Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK_LEGACY, "Md Incremental Refresh Order Book Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK_LEGACY, "Snapshot Full Refresh Order Book Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK, "Md Incremental Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY, "Md Incremental Refresh Trade Summary" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK, "Snapshot Full Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD, "Md Instrument Definition Spread" },
    { 0, NULL }
};

/* Mktdata Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_mktdata_payload_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return dissect_globex_mdp3_channel_reset(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
        return offset;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return dissect_globex_mdp3_admin_login(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return dissect_globex_mdp3_admin_logout_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_future_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_spread_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return dissect_globex_mdp3_security_status(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_book_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return dissect_globex_mdp3_md_incremental_refresh_volume(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY:
        return dissect_globex_mdp3_snapshot_full_refresh_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_globex_mdp3_quote_request_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_option_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_order_book_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK_LEGACY:
        return dissect_globex_mdp3_snapshot_full_refresh_order_book_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_book_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_order_book_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH:
        return dissect_globex_mdp3_snapshot_full_refresh_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_snapshot_full_refresh_order_book_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE:
        return dissect_globex_mdp3_md_instrument_definition_future_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION:
        return dissect_globex_mdp3_md_instrument_definition_option_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD:
        return dissect_globex_mdp3_md_instrument_definition_spread_v19(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_mktdata_payload_messages_v18[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY, "Md Instrument Definition Spread" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE, "Md Incremental Refresh Trade" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY, "Md Incremental Refresh Trade Summary" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK_LEGACY, "Md Incremental Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK_LEGACY, "Snapshot Full Refresh Order Book" },
    { 0, NULL }
};

/* Mktdata Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_mktdata_payload_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return dissect_globex_mdp3_channel_reset(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
        return offset;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return dissect_globex_mdp3_admin_login(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return dissect_globex_mdp3_admin_logout_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_future_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_spread_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return dissect_globex_mdp3_security_status(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_book_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE:
        return dissect_globex_mdp3_md_incremental_refresh_trade(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return dissect_globex_mdp3_md_incremental_refresh_volume_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY:
        return dissect_globex_mdp3_snapshot_full_refresh_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_globex_mdp3_quote_request_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_option_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_order_book_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK_LEGACY:
        return dissect_globex_mdp3_snapshot_full_refresh_order_book_v18(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_mktdata_payload_messages_v16[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY, "Md Instrument Definition Spread" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE, "Md Incremental Refresh Trade" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY, "Md Incremental Refresh Trade Summary" },
    { 0, NULL }
};

/* Mktdata Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_mktdata_payload_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return dissect_globex_mdp3_channel_reset(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
        return offset;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return dissect_globex_mdp3_admin_login(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return dissect_globex_mdp3_admin_logout_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_future_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_spread_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return dissect_globex_mdp3_security_status(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_book_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE:
        return dissect_globex_mdp3_md_incremental_refresh_trade(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return dissect_globex_mdp3_md_incremental_refresh_volume_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY:
        return dissect_globex_mdp3_snapshot_full_refresh_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_globex_mdp3_quote_request_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_option_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_v16(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_mktdata_payload_messages_v15[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY, "Md Instrument Definition Spread" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE, "Md Incremental Refresh Trade" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY, "Md Incremental Refresh Trade Summary" },
    { 0, NULL }
};

/* Mktdata Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_mktdata_payload_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return dissect_globex_mdp3_channel_reset(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
        return offset;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return dissect_globex_mdp3_admin_login(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return dissect_globex_mdp3_admin_logout_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_future_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_spread_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return dissect_globex_mdp3_security_status(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_book_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE:
        return dissect_globex_mdp3_md_incremental_refresh_trade(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return dissect_globex_mdp3_md_incremental_refresh_volume_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY:
        return dissect_globex_mdp3_snapshot_full_refresh_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_globex_mdp3_quote_request_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_option_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_v15(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_mdpsessionmgmt_payload_messages[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATE, "Negotiate" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT, "Negotiation Reject" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE, "Negotiation Response" },
    { GLOBEX_MDP3_TEMPLATE_ID_TERMINATE, "Terminate" },
    { GLOBEX_MDP3_TEMPLATE_ID_MARKET_DATA_REQUEST, "Market Data Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK, "Request Ack" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT, "Request Reject" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_LIST_REQUEST, "Security List Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_REQUEST, "Security Status Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_SUBSCRIBER_HEARTBEAT, "Subscriber Heartbeat" },
    { 0, NULL }
};

/* Mdpsessionmgmt Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_mdpsessionmgmt_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATE:
        return dissect_globex_mdp3_negotiate(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT:
        return dissect_globex_mdp3_negotiation_reject(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE:
        return dissect_globex_mdp3_negotiation_response(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_TERMINATE:
        return dissect_globex_mdp3_terminate(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MARKET_DATA_REQUEST:
        return dissect_globex_mdp3_market_data_request(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK:
        return dissect_globex_mdp3_request_ack(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT:
        return dissect_globex_mdp3_request_reject(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_LIST_REQUEST:
        return dissect_globex_mdp3_security_list_request(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_REQUEST:
        return dissect_globex_mdp3_security_status_request(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SUBSCRIBER_HEARTBEAT: /* Subscriber Heartbeat */
        return offset;
    }

    return offset;
}

static const value_string globex_mdp3_client_tcp_packet_messages[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATE, "Negotiate" },
    { GLOBEX_MDP3_TEMPLATE_ID_TERMINATE, "Terminate" },
    { GLOBEX_MDP3_TEMPLATE_ID_MARKET_DATA_REQUEST, "Market Data Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_LIST_REQUEST, "Security List Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_REQUEST, "Security Status Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_SUBSCRIBER_HEARTBEAT, "Subscriber Heartbeat" },
    { 0, NULL }
};

/* Client Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_client_tcp_packet_client_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATE:
        return dissect_globex_mdp3_negotiate(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_TERMINATE:
        return dissect_globex_mdp3_terminate(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MARKET_DATA_REQUEST:
        return dissect_globex_mdp3_market_data_request(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_LIST_REQUEST:
        return dissect_globex_mdp3_security_list_request(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_REQUEST:
        return dissect_globex_mdp3_security_status_request(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SUBSCRIBER_HEARTBEAT: /* Subscriber Heartbeat */
        return offset;
    }

    return offset;
}

static const value_string globex_mdp3_server_tcp_packet_messages[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK, "Md Incremental Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY, "Md Incremental Refresh Trade Summary" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK, "Snapshot Full Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD, "Md Instrument Definition Spread" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME, "Md Instrument Definition Fixed Income" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO, "Md Instrument Definition Repo" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS, "Snapshot Refresh Top Orders" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP, "Security Status Workup" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP, "Snapshot Full Refresh Tcp" },
    { GLOBEX_MDP3_TEMPLATE_ID_COLLATERAL_MARKET_VALUE, "Collateral Market Value" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FX, "Md Instrument Definition Fx" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LONG_QTY, "Md Incremental Refresh Book Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LONG_QTY, "Md Incremental Refresh Trade Summary Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME_LONG_QTY, "Md Incremental Refresh Volume Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LONG_QTY, "Md Incremental Refresh Session Statistics Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP_LONG_QTY, "Snapshot Full Refresh Tcp Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LONG_QTY, "Snapshot Full Refresh Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT, "Negotiation Reject" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE, "Negotiation Response" },
    { GLOBEX_MDP3_TEMPLATE_ID_TERMINATE, "Terminate" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK, "Request Ack" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT, "Request Reject" },
    { 0, NULL }
};

/* Server Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_server_tcp_packet_server_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return dissect_globex_mdp3_channel_reset(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
        return offset;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return dissect_globex_mdp3_admin_login(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return dissect_globex_mdp3_admin_logout(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return dissect_globex_mdp3_security_status(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return dissect_globex_mdp3_md_incremental_refresh_volume(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_globex_mdp3_quote_request(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_order_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH:
        return dissect_globex_mdp3_snapshot_full_refresh(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_snapshot_full_refresh_order_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE:
        return dissect_globex_mdp3_md_instrument_definition_future(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION:
        return dissect_globex_mdp3_md_instrument_definition_option(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD:
        return dissect_globex_mdp3_md_instrument_definition_spread(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME:
        return dissect_globex_mdp3_md_instrument_definition_fixed_income(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO:
        return dissect_globex_mdp3_md_instrument_definition_repo(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS:
        return dissect_globex_mdp3_snapshot_refresh_top_orders(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP:
        return dissect_globex_mdp3_security_status_workup(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP:
        return dissect_globex_mdp3_snapshot_full_refresh_tcp(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_COLLATERAL_MARKET_VALUE:
        return dissect_globex_mdp3_collateral_market_value(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FX:
        return dissect_globex_mdp3_md_instrument_definition_fx(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LONG_QTY:
        return dissect_globex_mdp3_md_incremental_refresh_book_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LONG_QTY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME_LONG_QTY:
        return dissect_globex_mdp3_md_incremental_refresh_volume_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LONG_QTY:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP_LONG_QTY:
        return dissect_globex_mdp3_snapshot_full_refresh_tcp_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LONG_QTY:
        return dissect_globex_mdp3_snapshot_full_refresh_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT:
        return dissect_globex_mdp3_negotiation_reject(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE:
        return dissect_globex_mdp3_negotiation_response(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_TERMINATE:
        return dissect_globex_mdp3_terminate(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK:
        return dissect_globex_mdp3_request_ack(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT:
        return dissect_globex_mdp3_request_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_server_tcp_packet_messages_v112[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK, "Md Incremental Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY, "Md Incremental Refresh Trade Summary" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK, "Snapshot Full Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD, "Md Instrument Definition Spread" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME, "Md Instrument Definition Fixed Income" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO, "Md Instrument Definition Repo" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS, "Snapshot Refresh Top Orders" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP, "Security Status Workup" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP, "Snapshot Full Refresh Tcp" },
    { GLOBEX_MDP3_TEMPLATE_ID_COLLATERAL_MARKET_VALUE, "Collateral Market Value" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FX, "Md Instrument Definition Fx" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LONG_QTY, "Md Incremental Refresh Book Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LONG_QTY, "Md Incremental Refresh Trade Summary Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME_LONG_QTY, "Md Incremental Refresh Volume Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LONG_QTY, "Md Incremental Refresh Session Statistics Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP_LONG_QTY, "Snapshot Full Refresh Tcp Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LONG_QTY, "Snapshot Full Refresh Long Qty" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT, "Negotiation Reject" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE, "Negotiation Response" },
    { GLOBEX_MDP3_TEMPLATE_ID_TERMINATE, "Terminate" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK, "Request Ack" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT, "Request Reject" },
    { 0, NULL }
};

/* Server Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_server_tcp_packet_server_payload_v112(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return dissect_globex_mdp3_channel_reset(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
        return offset;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return dissect_globex_mdp3_admin_login(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return dissect_globex_mdp3_admin_logout(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return dissect_globex_mdp3_security_status(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return dissect_globex_mdp3_md_incremental_refresh_volume(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_globex_mdp3_quote_request(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_order_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH:
        return dissect_globex_mdp3_snapshot_full_refresh(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_snapshot_full_refresh_order_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE:
        return dissect_globex_mdp3_md_instrument_definition_future(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION:
        return dissect_globex_mdp3_md_instrument_definition_option(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD:
        return dissect_globex_mdp3_md_instrument_definition_spread(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME:
        return dissect_globex_mdp3_md_instrument_definition_fixed_income(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO:
        return dissect_globex_mdp3_md_instrument_definition_repo_v112(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS:
        return dissect_globex_mdp3_snapshot_refresh_top_orders(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP:
        return dissect_globex_mdp3_security_status_workup(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP:
        return dissect_globex_mdp3_snapshot_full_refresh_tcp(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_COLLATERAL_MARKET_VALUE:
        return dissect_globex_mdp3_collateral_market_value(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FX:
        return dissect_globex_mdp3_md_instrument_definition_fx_v112(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LONG_QTY:
        return dissect_globex_mdp3_md_incremental_refresh_book_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LONG_QTY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME_LONG_QTY:
        return dissect_globex_mdp3_md_incremental_refresh_volume_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LONG_QTY:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP_LONG_QTY:
        return dissect_globex_mdp3_snapshot_full_refresh_tcp_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LONG_QTY:
        return dissect_globex_mdp3_snapshot_full_refresh_long_qty(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT:
        return dissect_globex_mdp3_negotiation_reject(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE:
        return dissect_globex_mdp3_negotiation_response(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_TERMINATE:
        return dissect_globex_mdp3_terminate(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK:
        return dissect_globex_mdp3_request_ack(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT:
        return dissect_globex_mdp3_request_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_server_tcp_packet_messages_v111[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK, "Md Incremental Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY, "Md Incremental Refresh Trade Summary" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK, "Snapshot Full Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD, "Md Instrument Definition Spread" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME, "Md Instrument Definition Fixed Income" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO, "Md Instrument Definition Repo" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS, "Snapshot Refresh Top Orders" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP, "Security Status Workup" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP, "Snapshot Full Refresh Tcp" },
    { GLOBEX_MDP3_TEMPLATE_ID_COLLATERAL_MARKET_VALUE, "Collateral Market Value" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT, "Negotiation Reject" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE, "Negotiation Response" },
    { GLOBEX_MDP3_TEMPLATE_ID_TERMINATE, "Terminate" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK, "Request Ack" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT, "Request Reject" },
    { 0, NULL }
};

/* Server Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_server_tcp_packet_server_payload_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return dissect_globex_mdp3_channel_reset(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
        return offset;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return dissect_globex_mdp3_admin_login(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return dissect_globex_mdp3_admin_logout(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return dissect_globex_mdp3_security_status(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return dissect_globex_mdp3_md_incremental_refresh_volume(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_globex_mdp3_quote_request(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_order_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_v111(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH:
        return dissect_globex_mdp3_snapshot_full_refresh(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_snapshot_full_refresh_order_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE:
        return dissect_globex_mdp3_md_instrument_definition_future_v111(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION:
        return dissect_globex_mdp3_md_instrument_definition_option_v111(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD:
        return dissect_globex_mdp3_md_instrument_definition_spread_v111(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME:
        return dissect_globex_mdp3_md_instrument_definition_fixed_income_v111(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO:
        return dissect_globex_mdp3_md_instrument_definition_repo_v111(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS:
        return dissect_globex_mdp3_snapshot_refresh_top_orders(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP:
        return dissect_globex_mdp3_security_status_workup(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP:
        return dissect_globex_mdp3_snapshot_full_refresh_tcp(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_COLLATERAL_MARKET_VALUE:
        return dissect_globex_mdp3_collateral_market_value(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT:
        return dissect_globex_mdp3_negotiation_reject(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE:
        return dissect_globex_mdp3_negotiation_response(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_TERMINATE:
        return dissect_globex_mdp3_terminate(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK:
        return dissect_globex_mdp3_request_ack(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT:
        return dissect_globex_mdp3_request_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_server_tcp_packet_messages_v110[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK, "Md Incremental Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY, "Md Incremental Refresh Trade Summary" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK, "Snapshot Full Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD, "Md Instrument Definition Spread" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME, "Md Instrument Definition Fixed Income" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO, "Md Instrument Definition Repo" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS, "Snapshot Refresh Top Orders" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP, "Security Status Workup" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP, "Snapshot Full Refresh Tcp" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT, "Negotiation Reject" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE, "Negotiation Response" },
    { GLOBEX_MDP3_TEMPLATE_ID_TERMINATE, "Terminate" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK, "Request Ack" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT, "Request Reject" },
    { 0, NULL }
};

/* Server Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_server_tcp_packet_server_payload_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return dissect_globex_mdp3_channel_reset(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
        return offset;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return dissect_globex_mdp3_admin_login(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return dissect_globex_mdp3_admin_logout(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return dissect_globex_mdp3_security_status(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return dissect_globex_mdp3_md_incremental_refresh_volume(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_globex_mdp3_quote_request(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_order_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_v110(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH:
        return dissect_globex_mdp3_snapshot_full_refresh(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_snapshot_full_refresh_order_book(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE:
        return dissect_globex_mdp3_md_instrument_definition_future_v110(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION:
        return dissect_globex_mdp3_md_instrument_definition_option_v110(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD:
        return dissect_globex_mdp3_md_instrument_definition_spread_v110(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME:
        return dissect_globex_mdp3_md_instrument_definition_fixed_income_v110(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO:
        return dissect_globex_mdp3_md_instrument_definition_repo_v110(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS:
        return dissect_globex_mdp3_snapshot_refresh_top_orders(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP:
        return dissect_globex_mdp3_security_status_workup(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP:
        return dissect_globex_mdp3_snapshot_full_refresh_tcp(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT:
        return dissect_globex_mdp3_negotiation_reject(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE:
        return dissect_globex_mdp3_negotiation_response(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_TERMINATE:
        return dissect_globex_mdp3_terminate(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK:
        return dissect_globex_mdp3_request_ack(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT:
        return dissect_globex_mdp3_request_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_server_tcp_packet_messages_v19[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY, "Md Instrument Definition Future Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY, "Md Instrument Definition Spread Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY, "Md Incremental Refresh Book Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY, "Md Incremental Refresh Daily Statistics Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY, "Md Incremental Refresh Limits Banding Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY, "Md Incremental Refresh Session Statistics Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY, "Snapshot Full Refresh Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY, "Md Instrument Definition Option Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY, "Md Incremental Refresh Trade Summary Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK_LEGACY, "Md Incremental Refresh Order Book Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK_LEGACY, "Snapshot Full Refresh Order Book Legacy" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK, "Md Incremental Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY, "Md Incremental Refresh Trade Summary" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK, "Snapshot Full Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD, "Md Instrument Definition Spread" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT, "Negotiation Reject" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE, "Negotiation Response" },
    { GLOBEX_MDP3_TEMPLATE_ID_TERMINATE, "Terminate" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK, "Request Ack" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT, "Request Reject" },
    { 0, NULL }
};

/* Server Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_server_tcp_packet_server_payload_v19(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return dissect_globex_mdp3_channel_reset(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
        return offset;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return dissect_globex_mdp3_admin_login(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return dissect_globex_mdp3_admin_logout_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_future_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_spread_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return dissect_globex_mdp3_security_status(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_book_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return dissect_globex_mdp3_md_incremental_refresh_volume(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY:
        return dissect_globex_mdp3_snapshot_full_refresh_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_globex_mdp3_quote_request_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_option_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_order_book_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK_LEGACY:
        return dissect_globex_mdp3_snapshot_full_refresh_order_book_legacy(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_book_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_md_incremental_refresh_order_book_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH:
        return dissect_globex_mdp3_snapshot_full_refresh_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK:
        return dissect_globex_mdp3_snapshot_full_refresh_order_book_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE:
        return dissect_globex_mdp3_md_instrument_definition_future_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION:
        return dissect_globex_mdp3_md_instrument_definition_option_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD:
        return dissect_globex_mdp3_md_instrument_definition_spread_v19(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT:
        return dissect_globex_mdp3_negotiation_reject(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE:
        return dissect_globex_mdp3_negotiation_response(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_TERMINATE:
        return dissect_globex_mdp3_terminate(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK:
        return dissect_globex_mdp3_request_ack(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT:
        return dissect_globex_mdp3_request_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_server_tcp_packet_messages_v18[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY, "Md Instrument Definition Spread" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE, "Md Incremental Refresh Trade" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY, "Md Incremental Refresh Trade Summary" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK_LEGACY, "Md Incremental Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK_LEGACY, "Snapshot Full Refresh Order Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT, "Negotiation Reject" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE, "Negotiation Response" },
    { GLOBEX_MDP3_TEMPLATE_ID_TERMINATE, "Terminate" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK, "Request Ack" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT, "Request Reject" },
    { 0, NULL }
};

/* Server Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_server_tcp_packet_server_payload_v18(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return dissect_globex_mdp3_channel_reset(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
        return offset;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return dissect_globex_mdp3_admin_login(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return dissect_globex_mdp3_admin_logout_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_future_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_spread_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return dissect_globex_mdp3_security_status(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_book_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE:
        return dissect_globex_mdp3_md_incremental_refresh_trade(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return dissect_globex_mdp3_md_incremental_refresh_volume_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY:
        return dissect_globex_mdp3_snapshot_full_refresh_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_globex_mdp3_quote_request_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_option_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_order_book_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK_LEGACY:
        return dissect_globex_mdp3_snapshot_full_refresh_order_book_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT:
        return dissect_globex_mdp3_negotiation_reject(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE:
        return dissect_globex_mdp3_negotiation_response(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_TERMINATE:
        return dissect_globex_mdp3_terminate(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK:
        return dissect_globex_mdp3_request_ack(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT:
        return dissect_globex_mdp3_request_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_server_tcp_packet_messages_v16[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY, "Md Instrument Definition Spread" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE, "Md Incremental Refresh Trade" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY, "Md Incremental Refresh Trade Summary" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT, "Negotiation Reject" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE, "Negotiation Response" },
    { GLOBEX_MDP3_TEMPLATE_ID_TERMINATE, "Terminate" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK, "Request Ack" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT, "Request Reject" },
    { 0, NULL }
};

/* Server Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_server_tcp_packet_server_payload_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return dissect_globex_mdp3_channel_reset(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
        return offset;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return dissect_globex_mdp3_admin_login(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return dissect_globex_mdp3_admin_logout_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_future_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_spread_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return dissect_globex_mdp3_security_status(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_book_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE:
        return dissect_globex_mdp3_md_incremental_refresh_trade(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return dissect_globex_mdp3_md_incremental_refresh_volume_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY:
        return dissect_globex_mdp3_snapshot_full_refresh_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_globex_mdp3_quote_request_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_option_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_v16(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT:
        return dissect_globex_mdp3_negotiation_reject(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE:
        return dissect_globex_mdp3_negotiation_response(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_TERMINATE:
        return dissect_globex_mdp3_terminate(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK:
        return dissect_globex_mdp3_request_ack(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT:
        return dissect_globex_mdp3_request_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string globex_mdp3_server_tcp_packet_messages_v15[] = {
    { GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET, "Channel Reset" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT, "Admin Heartbeat" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN, "Admin Login" },
    { GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT, "Admin Logout" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY, "Md Instrument Definition Future" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY, "Md Instrument Definition Spread" },
    { GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS, "Security Status" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY, "Md Incremental Refresh Book" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY, "Md Incremental Refresh Daily Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY, "Md Incremental Refresh Limits Banding" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY, "Md Incremental Refresh Session Statistics" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE, "Md Incremental Refresh Trade" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME, "Md Incremental Refresh Volume" },
    { GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY, "Snapshot Full Refresh" },
    { GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY, "Md Instrument Definition Option" },
    { GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY, "Md Incremental Refresh Trade Summary" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT, "Negotiation Reject" },
    { GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE, "Negotiation Response" },
    { GLOBEX_MDP3_TEMPLATE_ID_TERMINATE, "Terminate" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK, "Request Ack" },
    { GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT, "Request Reject" },
    { 0, NULL }
};

/* Server Payload: dispatch on template_id */
static unsigned
dissect_globex_mdp3_server_tcp_packet_server_payload_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return dissect_globex_mdp3_channel_reset(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
        return offset;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return dissect_globex_mdp3_admin_login(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return dissect_globex_mdp3_admin_logout_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_future_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_spread_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return dissect_globex_mdp3_security_status(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_book_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_daily_statistics_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_limits_banding_v18(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_session_statistics_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE:
        return dissect_globex_mdp3_md_incremental_refresh_trade(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return dissect_globex_mdp3_md_incremental_refresh_volume_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY:
        return dissect_globex_mdp3_snapshot_full_refresh_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_globex_mdp3_quote_request_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY:
        return dissect_globex_mdp3_md_instrument_definition_option_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY:
        return dissect_globex_mdp3_md_incremental_refresh_trade_summary_v15(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT:
        return dissect_globex_mdp3_negotiation_reject(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE:
        return dissect_globex_mdp3_negotiation_response(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_TERMINATE:
        return dissect_globex_mdp3_terminate(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK:
        return dissect_globex_mdp3_request_ack(tvb, pinfo, tree, offset);
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT:
        return dissect_globex_mdp3_request_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

/* Show preference of the dispatched message */
static bool
globex_mdp3_udp_packet_show(uint32_t schema_id)
{
    switch (schema_id) {
    case GLOBEX_MDP3_SCHEMA_ID_MKTDATA:
        return globex_mdp3_show_schema_messages;
    case GLOBEX_MDP3_SCHEMA_ID_MDPSESSIONMGMT:
        return globex_mdp3_show_schema_messages;
    }

    return true;
}

typedef struct globex_mdp3_udp_packet_parse globex_mdp3_udp_packet_parse;

struct globex_mdp3_udp_packet_parse {
    const value_string *messages;
    unsigned (*dissect)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id);
};

static const globex_mdp3_udp_packet_parse globex_mdp3_udp_packet_parse_v113 = { globex_mdp3_udp_packet_messages, dissect_globex_mdp3_udp_packet_payload };
static const globex_mdp3_udp_packet_parse globex_mdp3_udp_packet_parse_v112 = { globex_mdp3_udp_packet_messages_v112, dissect_globex_mdp3_udp_packet_payload_v112 };
static const globex_mdp3_udp_packet_parse globex_mdp3_udp_packet_parse_v111 = { globex_mdp3_udp_packet_messages_v111, dissect_globex_mdp3_udp_packet_payload_v111 };
static const globex_mdp3_udp_packet_parse globex_mdp3_udp_packet_parse_v110 = { globex_mdp3_udp_packet_messages_v110, dissect_globex_mdp3_udp_packet_payload_v110 };
static const globex_mdp3_udp_packet_parse globex_mdp3_udp_packet_parse_v19 = { globex_mdp3_udp_packet_messages_v19, dissect_globex_mdp3_udp_packet_payload_v19 };
static const globex_mdp3_udp_packet_parse globex_mdp3_udp_packet_parse_v18 = { globex_mdp3_udp_packet_messages_v18, dissect_globex_mdp3_udp_packet_payload_v18 };
static const globex_mdp3_udp_packet_parse globex_mdp3_udp_packet_parse_v16 = { globex_mdp3_udp_packet_messages_v16, dissect_globex_mdp3_udp_packet_payload_v16 };
static const globex_mdp3_udp_packet_parse globex_mdp3_udp_packet_parse_v15 = { globex_mdp3_udp_packet_messages_v15, dissect_globex_mdp3_udp_packet_payload_v15 };

/* Parse tree of the selected version */
static const globex_mdp3_udp_packet_parse *
globex_mdp3_udp_packet_parse_for(int version)
{
    switch (version) {
    case GLOBEX_MDP3_VERSION_1_12:
        return &globex_mdp3_udp_packet_parse_v112;
    case GLOBEX_MDP3_VERSION_1_11:
        return &globex_mdp3_udp_packet_parse_v111;
    case GLOBEX_MDP3_VERSION_1_10:
        return &globex_mdp3_udp_packet_parse_v110;
    case GLOBEX_MDP3_VERSION_1_9:
        return &globex_mdp3_udp_packet_parse_v19;
    case GLOBEX_MDP3_VERSION_1_8:
        return &globex_mdp3_udp_packet_parse_v18;
    case GLOBEX_MDP3_VERSION_1_6:
        return &globex_mdp3_udp_packet_parse_v16;
    case GLOBEX_MDP3_VERSION_1_5:
        return &globex_mdp3_udp_packet_parse_v15;
    default:
        return &globex_mdp3_udp_packet_parse_v113;
    }
}

/* Show preference of the dispatched message */
static bool
globex_mdp3_client_tcp_packet_show(uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATE:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_TERMINATE:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MARKET_DATA_REQUEST:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_LIST_REQUEST:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_REQUEST:
        return globex_mdp3_show_application_messages;
    }

    return true;
}

typedef struct globex_mdp3_client_tcp_packet_parse globex_mdp3_client_tcp_packet_parse;

struct globex_mdp3_client_tcp_packet_parse {
    const value_string *messages;
    unsigned (*dissect)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
};

static const globex_mdp3_client_tcp_packet_parse globex_mdp3_client_tcp_packet_parse_v113 = { globex_mdp3_client_tcp_packet_messages, dissect_globex_mdp3_client_tcp_packet_client_payload };
static const globex_mdp3_client_tcp_packet_parse globex_mdp3_client_tcp_packet_parse_v112 = { globex_mdp3_client_tcp_packet_messages, dissect_globex_mdp3_client_tcp_packet_client_payload };
static const globex_mdp3_client_tcp_packet_parse globex_mdp3_client_tcp_packet_parse_v111 = { globex_mdp3_client_tcp_packet_messages, dissect_globex_mdp3_client_tcp_packet_client_payload };
static const globex_mdp3_client_tcp_packet_parse globex_mdp3_client_tcp_packet_parse_v110 = { globex_mdp3_client_tcp_packet_messages, dissect_globex_mdp3_client_tcp_packet_client_payload };
static const globex_mdp3_client_tcp_packet_parse globex_mdp3_client_tcp_packet_parse_v19 = { globex_mdp3_client_tcp_packet_messages, dissect_globex_mdp3_client_tcp_packet_client_payload };
static const globex_mdp3_client_tcp_packet_parse globex_mdp3_client_tcp_packet_parse_v18 = { globex_mdp3_client_tcp_packet_messages, dissect_globex_mdp3_client_tcp_packet_client_payload };
static const globex_mdp3_client_tcp_packet_parse globex_mdp3_client_tcp_packet_parse_v16 = { globex_mdp3_client_tcp_packet_messages, dissect_globex_mdp3_client_tcp_packet_client_payload };
static const globex_mdp3_client_tcp_packet_parse globex_mdp3_client_tcp_packet_parse_v15 = { globex_mdp3_client_tcp_packet_messages, dissect_globex_mdp3_client_tcp_packet_client_payload };

/* Parse tree of the selected version */
static const globex_mdp3_client_tcp_packet_parse *
globex_mdp3_client_tcp_packet_parse_for(int version)
{
    switch (version) {
    case GLOBEX_MDP3_VERSION_1_12:
        return &globex_mdp3_client_tcp_packet_parse_v112;
    case GLOBEX_MDP3_VERSION_1_11:
        return &globex_mdp3_client_tcp_packet_parse_v111;
    case GLOBEX_MDP3_VERSION_1_10:
        return &globex_mdp3_client_tcp_packet_parse_v110;
    case GLOBEX_MDP3_VERSION_1_9:
        return &globex_mdp3_client_tcp_packet_parse_v19;
    case GLOBEX_MDP3_VERSION_1_8:
        return &globex_mdp3_client_tcp_packet_parse_v18;
    case GLOBEX_MDP3_VERSION_1_6:
        return &globex_mdp3_client_tcp_packet_parse_v16;
    case GLOBEX_MDP3_VERSION_1_5:
        return &globex_mdp3_client_tcp_packet_parse_v15;
    default:
        return &globex_mdp3_client_tcp_packet_parse_v113;
    }
}

/* Show preference of the dispatched message */
static bool
globex_mdp3_server_tcp_packet_show(uint32_t template_id)
{
    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_COLLATERAL_MARKET_VALUE:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FX:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LONG_QTY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LONG_QTY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME_LONG_QTY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LONG_QTY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP_LONG_QTY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LONG_QTY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_TERMINATE:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK_LEGACY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK_LEGACY:
        return globex_mdp3_show_application_messages;
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE:
        return globex_mdp3_show_application_messages;
    }

    return true;
}

typedef struct globex_mdp3_server_tcp_packet_parse globex_mdp3_server_tcp_packet_parse;

struct globex_mdp3_server_tcp_packet_parse {
    const value_string *messages;
    unsigned (*dissect)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
};

static const globex_mdp3_server_tcp_packet_parse globex_mdp3_server_tcp_packet_parse_v113 = { globex_mdp3_server_tcp_packet_messages, dissect_globex_mdp3_server_tcp_packet_server_payload };
static const globex_mdp3_server_tcp_packet_parse globex_mdp3_server_tcp_packet_parse_v112 = { globex_mdp3_server_tcp_packet_messages_v112, dissect_globex_mdp3_server_tcp_packet_server_payload_v112 };
static const globex_mdp3_server_tcp_packet_parse globex_mdp3_server_tcp_packet_parse_v111 = { globex_mdp3_server_tcp_packet_messages_v111, dissect_globex_mdp3_server_tcp_packet_server_payload_v111 };
static const globex_mdp3_server_tcp_packet_parse globex_mdp3_server_tcp_packet_parse_v110 = { globex_mdp3_server_tcp_packet_messages_v110, dissect_globex_mdp3_server_tcp_packet_server_payload_v110 };
static const globex_mdp3_server_tcp_packet_parse globex_mdp3_server_tcp_packet_parse_v19 = { globex_mdp3_server_tcp_packet_messages_v19, dissect_globex_mdp3_server_tcp_packet_server_payload_v19 };
static const globex_mdp3_server_tcp_packet_parse globex_mdp3_server_tcp_packet_parse_v18 = { globex_mdp3_server_tcp_packet_messages_v18, dissect_globex_mdp3_server_tcp_packet_server_payload_v18 };
static const globex_mdp3_server_tcp_packet_parse globex_mdp3_server_tcp_packet_parse_v16 = { globex_mdp3_server_tcp_packet_messages_v16, dissect_globex_mdp3_server_tcp_packet_server_payload_v16 };
static const globex_mdp3_server_tcp_packet_parse globex_mdp3_server_tcp_packet_parse_v15 = { globex_mdp3_server_tcp_packet_messages_v15, dissect_globex_mdp3_server_tcp_packet_server_payload_v15 };

/* Parse tree of the selected version */
static const globex_mdp3_server_tcp_packet_parse *
globex_mdp3_server_tcp_packet_parse_for(int version)
{
    switch (version) {
    case GLOBEX_MDP3_VERSION_1_12:
        return &globex_mdp3_server_tcp_packet_parse_v112;
    case GLOBEX_MDP3_VERSION_1_11:
        return &globex_mdp3_server_tcp_packet_parse_v111;
    case GLOBEX_MDP3_VERSION_1_10:
        return &globex_mdp3_server_tcp_packet_parse_v110;
    case GLOBEX_MDP3_VERSION_1_9:
        return &globex_mdp3_server_tcp_packet_parse_v19;
    case GLOBEX_MDP3_VERSION_1_8:
        return &globex_mdp3_server_tcp_packet_parse_v18;
    case GLOBEX_MDP3_VERSION_1_6:
        return &globex_mdp3_server_tcp_packet_parse_v16;
    case GLOBEX_MDP3_VERSION_1_5:
        return &globex_mdp3_server_tcp_packet_parse_v15;
    default:
        return &globex_mdp3_server_tcp_packet_parse_v113;
    }
}

/* Is the port the acceptor's, by preference or by the declared ports? */
static bool
globex_mdp3_acceptor_port(uint32_t port)
{
    return port != 0 && (port == globex_mdp3_pref_acceptor_port || port == 14310 || port == 14314 || port == 14315 || port == 14340 || port == 14361 || port == 14382 || port == 15320 || port == 15340 || port == 15360);
}

/* Connection role of the frame's sender */
static int
globex_mdp3_role(packet_info *pinfo)
{
    if (globex_mdp3_pref_assume_role != GLOBEX_MDP3_ROLE_RESOLVE) {
        return globex_mdp3_pref_assume_role;
    }

    if (globex_mdp3_acceptor_port(pinfo->destport)) {
        return GLOBEX_MDP3_ROLE_INITIATOR;
    }

    if (globex_mdp3_acceptor_port(pinfo->srcport)) {
        return GLOBEX_MDP3_ROLE_ACCEPTOR;
    }

    globex_mdp3_conversation *session = globex_mdp3_conversation_of(pinfo);

    bool first = pinfo->srcport == session->port
        && addresses_equal(&pinfo->src, &session->initiator);

    if (globex_mdp3_pref_swap_sides) {
        first = !first;
    }

    if (session->swapped) {
        first = !first;
    }

    return first ? GLOBEX_MDP3_ROLE_INITIATOR : GLOBEX_MDP3_ROLE_ACCEPTOR;
}

/* Swap the resolved sides of the frame's conversation */
static void
globex_mdp3_swap(packet_info *pinfo)
{
    globex_mdp3_conversation *session = globex_mdp3_conversation_of(pinfo);

    session->swapped = !session->swapped;
}

/* Binary Packet Header */
static unsigned
dissect_globex_mdp3_udp_packet_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_tree *header = proto_tree_add_subtree(tree, tvb, offset, GLOBEX_MDP3_UDP_PACKET_HEADER_SIZE,
        ett_globex_mdp3_header, NULL, "Binary Packet Header");

    offset = parse_globex_mdp3_packet_sequence_number(tvb, pinfo, header, offset);
    offset = parse_globex_mdp3_sending_time(tvb, pinfo, header, offset);

    return offset;
}

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_globex_mdp3_udp_packet_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const globex_mdp3_udp_packet_parse *parse)
{
    uint32_t message_size = tvb_get_letohs(tvb, offset);
    uint32_t schema_id = tvb_get_letohs(tvb, offset + 6);

    const char *name = val_to_str(pinfo->pool, schema_id, parse->messages, "Unknown (%u)");

    proto_tree *message = globex_mdp3_udp_packet_show(schema_id)
        ? proto_tree_add_subtree(tree, tvb, offset, message_size, ett_globex_mdp3_message, NULL, name)
        : tree;

    unsigned position = offset;

    position = dissect_globex_mdp3_message_header(tvb, pinfo, message, position);

    position = parse->dissect(tvb, pinfo, message, position, schema_id);

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + message_size) {
        expert_add_info(pinfo, message, &ei_globex_mdp3_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (message_size == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return message_size;
}

/* Messages to the end of the payload, returns the position after the last message */
static unsigned
dissect_globex_mdp3_udp_packet_messages(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const globex_mdp3_udp_packet_parse *parse)
{
    uint32_t messages = 0;

    while (offset < tvb_reported_length(tvb)) {
        offset += dissect_globex_mdp3_udp_packet_message(tvb, pinfo, tree, offset, parse);
        messages++;
    }

    col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SBE %s", messages, messages == 1 ? "Message" : "Messages");

    return offset;
}

/* Udp Packet: header then counted messages */
static int
dissect_globex_mdp3_udp_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    col_set_str(pinfo->cinfo, COL_PROTOCOL, "GLOBEX/MDP3");
    col_clear(pinfo->cinfo, COL_INFO);

    proto_item *item = proto_tree_add_item(tree, proto_globex_mdp3, tvb, 0, -1, ENC_NA);
    proto_tree *packet = proto_item_add_subtree(item, ett_globex_mdp3);

    uint64_t seconds = tvb_get_letoh64(tvb, 4) / UINT64_C(1000000000);
    int declared = tvb_captured_length(tvb) >= 22
        ? (int)tvb_get_letohs(tvb, 20)
        : -1;
    int version = globex_mdp3_version(seconds, declared);

    proto_item_append_text(item, " %s", globex_mdp3_version_name(version));

    const globex_mdp3_udp_packet_parse *parse = globex_mdp3_udp_packet_parse_for(version);
    unsigned position = dissect_globex_mdp3_udp_packet_header(tvb, pinfo, packet, 0);

    position = dissect_globex_mdp3_udp_packet_messages(tvb, pinfo, packet, position, parse);

    return (int)position;
}

/* Client Tcp Frame */
static unsigned
dissect_globex_mdp3_client_tcp_packet_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_tree *header = proto_tree_add_subtree(tree, tvb, offset, GLOBEX_MDP3_CLIENT_TCP_PACKET_HEADER_SIZE,
        ett_globex_mdp3_header, NULL, "Client Tcp Frame");

    offset = dissect_globex_mdp3_client_technical_header(tvb, pinfo, header, offset);

    return offset;
}

/* Globex Mdp3 message size adjusts the declared length */
#define GLOBEX_MDP3_CLIENT_TCP_PACKET_MESSAGE_ADJUSTMENT 14

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_globex_mdp3_client_tcp_packet_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const globex_mdp3_client_tcp_packet_parse *parse)
{
    uint32_t message_size = tvb_get_letohs(tvb, offset + 14);
    uint32_t template_id = tvb_get_letohs(tvb, offset + 18);

    const char *name = val_to_str(pinfo->pool, template_id, parse->messages, "Unknown (%u)");

    proto_tree *message = globex_mdp3_client_tcp_packet_show(template_id)
        ? proto_tree_add_subtree(tree, tvb, offset, message_size + GLOBEX_MDP3_CLIENT_TCP_PACKET_MESSAGE_ADJUSTMENT, ett_globex_mdp3_message, NULL, name)
        : tree;

    unsigned position = offset;

    position = dissect_globex_mdp3_client_technical_header(tvb, pinfo, message, position);
    position = dissect_globex_mdp3_message_header(tvb, pinfo, message, position);

    position = parse->dissect(tvb, pinfo, message, position, template_id);

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + message_size + GLOBEX_MDP3_CLIENT_TCP_PACKET_MESSAGE_ADJUSTMENT) {
        expert_add_info(pinfo, message, &ei_globex_mdp3_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (message_size + GLOBEX_MDP3_CLIENT_TCP_PACKET_MESSAGE_ADJUSTMENT == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return message_size + GLOBEX_MDP3_CLIENT_TCP_PACKET_MESSAGE_ADJUSTMENT;
}

/* Framed messages to the end of the stream, a partial
   frame asks the transport for its remaining bytes */
static unsigned
dissect_globex_mdp3_client_tcp_packet_messages(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const globex_mdp3_client_tcp_packet_parse *parse)
{
    uint32_t messages = 0;

    while (offset < tvb_reported_length(tvb)) {
        unsigned remaining = tvb_reported_length(tvb) - offset;

        if (remaining < GLOBEX_MDP3_CLIENT_TCP_PACKET_HEADER_SIZE + 16) {
            pinfo->desegment_offset = (int)offset;
            pinfo->desegment_len = DESEGMENT_ONE_MORE_SEGMENT;
            if (messages > 0) { col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SBE %s", messages, messages == 1 ? "Message" : "Messages"); }
            return tvb_captured_length(tvb);
        }

        unsigned frame = GLOBEX_MDP3_CLIENT_TCP_PACKET_HEADER_SIZE + tvb_get_letohs(tvb, offset + GLOBEX_MDP3_CLIENT_TCP_PACKET_HEADER_SIZE + 14) + GLOBEX_MDP3_CLIENT_TCP_PACKET_MESSAGE_ADJUSTMENT;

        if (remaining < frame) {
            pinfo->desegment_offset = (int)offset;
            pinfo->desegment_len = frame - remaining;
            if (messages > 0) { col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SBE %s", messages, messages == 1 ? "Message" : "Messages"); }
            return tvb_captured_length(tvb);
        }

        offset = dissect_globex_mdp3_client_tcp_packet_header(tvb, pinfo, tree, offset);
        offset += dissect_globex_mdp3_client_tcp_packet_message(tvb, pinfo, tree, offset, parse);
        messages++;
    }

    col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SBE %s", messages, messages == 1 ? "Message" : "Messages");

    return offset;
}

/* Client Tcp Packet: header then counted messages */
static int
dissect_globex_mdp3_client_tcp_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    col_set_str(pinfo->cinfo, COL_PROTOCOL, "GLOBEX/MDP3");
    col_clear(pinfo->cinfo, COL_INFO);

    proto_item *item = proto_tree_add_item(tree, proto_globex_mdp3, tvb, 0, -1, ENC_NA);
    proto_tree *packet = proto_item_add_subtree(item, ett_globex_mdp3);

    proto_item_append_text(item, ", Client");
    col_append_sep_str(pinfo->cinfo, COL_INFO, ", ", "Client");

    uint64_t seconds = (uint64_t)pinfo->abs_ts.secs;
    int declared = tvb_captured_length(tvb) >= 24
        ? (int)tvb_get_letohs(tvb, 22)
        : -1;
    int version = globex_mdp3_version(seconds, declared);

    proto_item_append_text(item, " %s", globex_mdp3_version_name(version));

    const globex_mdp3_client_tcp_packet_parse *parse = globex_mdp3_client_tcp_packet_parse_for(version);
    unsigned position = 0;

    position = dissect_globex_mdp3_client_tcp_packet_messages(tvb, pinfo, packet, position, parse);

    return (int)position;
}

/* Server Tcp Frame */
static unsigned
dissect_globex_mdp3_server_tcp_packet_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_tree *header = proto_tree_add_subtree(tree, tvb, offset, GLOBEX_MDP3_SERVER_TCP_PACKET_HEADER_SIZE,
        ett_globex_mdp3_header, NULL, "Server Tcp Frame");

    offset = dissect_globex_mdp3_server_technical_header(tvb, pinfo, header, offset);

    return offset;
}

/* Globex Mdp3 message size adjusts the declared length */
#define GLOBEX_MDP3_SERVER_TCP_PACKET_MESSAGE_ADJUSTMENT 14

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_globex_mdp3_server_tcp_packet_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const globex_mdp3_server_tcp_packet_parse *parse)
{
    uint32_t message_size = tvb_get_letohs(tvb, offset + 14);
    uint32_t template_id = tvb_get_letohs(tvb, offset + 18);

    const char *name = val_to_str(pinfo->pool, template_id, parse->messages, "Unknown (%u)");

    proto_tree *message = globex_mdp3_server_tcp_packet_show(template_id)
        ? proto_tree_add_subtree(tree, tvb, offset, message_size + GLOBEX_MDP3_SERVER_TCP_PACKET_MESSAGE_ADJUSTMENT, ett_globex_mdp3_message, NULL, name)
        : tree;

    unsigned position = offset;

    position = dissect_globex_mdp3_server_technical_header(tvb, pinfo, message, position);
    position = dissect_globex_mdp3_message_header(tvb, pinfo, message, position);

    position = parse->dissect(tvb, pinfo, message, position, template_id);

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + message_size + GLOBEX_MDP3_SERVER_TCP_PACKET_MESSAGE_ADJUSTMENT) {
        expert_add_info(pinfo, message, &ei_globex_mdp3_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (message_size + GLOBEX_MDP3_SERVER_TCP_PACKET_MESSAGE_ADJUSTMENT == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return message_size + GLOBEX_MDP3_SERVER_TCP_PACKET_MESSAGE_ADJUSTMENT;
}

/* Framed messages to the end of the stream, a partial
   frame asks the transport for its remaining bytes */
static unsigned
dissect_globex_mdp3_server_tcp_packet_messages(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const globex_mdp3_server_tcp_packet_parse *parse)
{
    uint32_t messages = 0;

    while (offset < tvb_reported_length(tvb)) {
        unsigned remaining = tvb_reported_length(tvb) - offset;

        if (remaining < GLOBEX_MDP3_SERVER_TCP_PACKET_HEADER_SIZE + 16) {
            pinfo->desegment_offset = (int)offset;
            pinfo->desegment_len = DESEGMENT_ONE_MORE_SEGMENT;
            if (messages > 0) { col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SBE %s", messages, messages == 1 ? "Message" : "Messages"); }
            return tvb_captured_length(tvb);
        }

        unsigned frame = GLOBEX_MDP3_SERVER_TCP_PACKET_HEADER_SIZE + tvb_get_letohs(tvb, offset + GLOBEX_MDP3_SERVER_TCP_PACKET_HEADER_SIZE + 14) + GLOBEX_MDP3_SERVER_TCP_PACKET_MESSAGE_ADJUSTMENT;

        if (remaining < frame) {
            pinfo->desegment_offset = (int)offset;
            pinfo->desegment_len = frame - remaining;
            if (messages > 0) { col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SBE %s", messages, messages == 1 ? "Message" : "Messages"); }
            return tvb_captured_length(tvb);
        }

        offset = dissect_globex_mdp3_server_tcp_packet_header(tvb, pinfo, tree, offset);
        offset += dissect_globex_mdp3_server_tcp_packet_message(tvb, pinfo, tree, offset, parse);
        messages++;
    }

    col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SBE %s", messages, messages == 1 ? "Message" : "Messages");

    return offset;
}

/* Server Tcp Packet: header then counted messages */
static int
dissect_globex_mdp3_server_tcp_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    col_set_str(pinfo->cinfo, COL_PROTOCOL, "GLOBEX/MDP3");
    col_clear(pinfo->cinfo, COL_INFO);

    proto_item *item = proto_tree_add_item(tree, proto_globex_mdp3, tvb, 0, -1, ENC_NA);
    proto_tree *packet = proto_item_add_subtree(item, ett_globex_mdp3);

    proto_item_append_text(item, ", Server");
    col_append_sep_str(pinfo->cinfo, COL_INFO, ", ", "Server");

    uint64_t seconds = (uint64_t)pinfo->abs_ts.secs;
    int declared = tvb_captured_length(tvb) >= 24
        ? (int)tvb_get_letohs(tvb, 22)
        : -1;
    int version = globex_mdp3_version(seconds, declared);

    proto_item_append_text(item, " %s", globex_mdp3_version_name(version));

    const globex_mdp3_server_tcp_packet_parse *parse = globex_mdp3_server_tcp_packet_parse_for(version);
    unsigned position = 0;

    position = dissect_globex_mdp3_server_tcp_packet_messages(tvb, pinfo, packet, position, parse);

    return (int)position;
}

static bool globex_mdp3_client_tcp_packet_heur_fingerprint(tvbuff_t *tvb);
static bool globex_mdp3_server_tcp_packet_heur_fingerprint(tvbuff_t *tvb);

/* Packet: the side of the transport and the sender's connection role */
static int
dissect_globex_mdp3(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    if (pinfo->ptype == PT_UDP) {
        return dissect_globex_mdp3_udp_packet(tvb, pinfo, tree, data);
    }

    if (globex_mdp3_role(pinfo) == GLOBEX_MDP3_ROLE_INITIATOR) {
        if (!globex_mdp3_client_tcp_packet_heur_fingerprint(tvb) && globex_mdp3_server_tcp_packet_heur_fingerprint(tvb)) {
            globex_mdp3_swap(pinfo);

            return dissect_globex_mdp3_server_tcp_packet(tvb, pinfo, tree, data);
        }

        return dissect_globex_mdp3_client_tcp_packet(tvb, pinfo, tree, data);
    }

    if (!globex_mdp3_server_tcp_packet_heur_fingerprint(tvb) && globex_mdp3_client_tcp_packet_heur_fingerprint(tvb)) {
        globex_mdp3_swap(pinfo);

        return dissect_globex_mdp3_client_tcp_packet(tvb, pinfo, tree, data);
    }

    return dissect_globex_mdp3_server_tcp_packet(tvb, pinfo, tree, data);
}

/* The fewest bytes any frame of the protocol holds, a header without messages */
#define GLOBEX_MDP3_MINIMUM_SIZE 12

/* The frame travels on a port the feed is assigned, the ports are the
   deployment's and held by preference */
static bool
globex_mdp3_heur_port(packet_info *pinfo)
{
    return value_is_in_range(globex_mdp3_pref_ports, pinfo->destport)
        || value_is_in_range(globex_mdp3_pref_ports, pinfo->srcport);
}

/* Does the frame pass every test of Udp Packet? */
static bool
globex_mdp3_udp_packet_heur_accepts(tvbuff_t *tvb _U_, packet_info *pinfo)
{
    if (!globex_mdp3_heur_port(pinfo)) {
        return false;
    }

    return true;
}

/* The frame must hold a complete header */
static bool
globex_mdp3_client_tcp_packet_heur_header(tvbuff_t *tvb)
{
    return tvb_captured_length(tvb) >= GLOBEX_MDP3_CLIENT_TCP_PACKET_HEADER_SIZE;
}

/* Encoding Type: Cme Sbe Message */
static bool
globex_mdp3_client_tcp_packet_heur_identifier(tvbuff_t *tvb)
{
    return tvb_get_letohs(tvb, 0) == 0xCAFE;
}

/* The first frame's declared length fits the stream */
static bool
globex_mdp3_client_tcp_packet_heur_frame(tvbuff_t *tvb)
{
    int frame = (int)(tvb_get_letohs(tvb, 14) + GLOBEX_MDP3_CLIENT_TCP_PACKET_MESSAGE_ADJUSTMENT);

    return frame >= GLOBEX_MDP3_CLIENT_TCP_PACKET_HEADER_SIZE && frame <= (int)tvb_reported_length(tvb);
}

/* Fingerprint of Client Tcp Packet: would its message dispatch accept the frame? */
static bool
globex_mdp3_client_tcp_packet_heur_fingerprint(tvbuff_t *tvb)
{
    if (tvb_captured_length(tvb) < 20) {
        return false;
    }

    uint32_t template_id = tvb_get_letohs(tvb, 18);

    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATE: /* Negotiate */
    case GLOBEX_MDP3_TEMPLATE_ID_TERMINATE: /* Terminate */
    case GLOBEX_MDP3_TEMPLATE_ID_MARKET_DATA_REQUEST: /* Market Data Request */
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_LIST_REQUEST: /* Security List Request */
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_REQUEST: /* Security Status Request */
    case GLOBEX_MDP3_TEMPLATE_ID_SUBSCRIBER_HEARTBEAT: /* Subscriber Heartbeat */
        return true;
    }

    return false;
}

/* Does the frame pass every test of Client Tcp Packet? */
static bool
globex_mdp3_client_tcp_packet_heur_accepts(tvbuff_t *tvb, packet_info *pinfo _U_)
{
    if (!globex_mdp3_client_tcp_packet_heur_header(tvb)) {
        return false;
    }

    if (!globex_mdp3_client_tcp_packet_heur_identifier(tvb)) {
        return false;
    }

    if (!globex_mdp3_client_tcp_packet_heur_frame(tvb)) {
        return false;
    }

    if (!globex_mdp3_client_tcp_packet_heur_fingerprint(tvb)) {
        return false;
    }

    return true;
}

/* The frame must hold a complete header */
static bool
globex_mdp3_server_tcp_packet_heur_header(tvbuff_t *tvb)
{
    return tvb_captured_length(tvb) >= GLOBEX_MDP3_SERVER_TCP_PACKET_HEADER_SIZE;
}

/* Encoding Type: Cme Sbe Message */
static bool
globex_mdp3_server_tcp_packet_heur_identifier(tvbuff_t *tvb)
{
    return tvb_get_letohs(tvb, 0) == 0xCAFE;
}

/* The first frame's declared length fits the stream */
static bool
globex_mdp3_server_tcp_packet_heur_frame(tvbuff_t *tvb)
{
    int frame = (int)(tvb_get_letohs(tvb, 14) + GLOBEX_MDP3_SERVER_TCP_PACKET_MESSAGE_ADJUSTMENT);

    return frame >= GLOBEX_MDP3_SERVER_TCP_PACKET_HEADER_SIZE && frame <= (int)tvb_reported_length(tvb);
}

/* Fingerprint of Server Tcp Packet: would its message dispatch accept the frame? */
static bool
globex_mdp3_server_tcp_packet_heur_fingerprint(tvbuff_t *tvb)
{
    if (tvb_captured_length(tvb) < 20) {
        return false;
    }

    uint32_t template_id = tvb_get_letohs(tvb, 18);

    switch (template_id) {
    case GLOBEX_MDP3_TEMPLATE_ID_CHANNEL_RESET: /* Channel Reset */
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_HEARTBEAT: /* Admin Heartbeat */
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGIN: /* Admin Login */
    case GLOBEX_MDP3_TEMPLATE_ID_ADMIN_LOGOUT: /* Admin Logout */
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS: /* Security Status */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME: /* Md Incremental Refresh Volume */
    case GLOBEX_MDP3_TEMPLATE_ID_QUOTE_REQUEST: /* Quote Request */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK: /* Md Incremental Refresh Book */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK: /* Md Incremental Refresh Order Book */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY: /* Md Incremental Refresh Trade Summary */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS: /* Md Incremental Refresh Daily Statistics */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING: /* Md Incremental Refresh Limits Banding */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS: /* Md Incremental Refresh Session Statistics */
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH: /* Snapshot Full Refresh */
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK: /* Snapshot Full Refresh Order Book */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE: /* Md Instrument Definition Future */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION: /* Md Instrument Definition Option */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD: /* Md Instrument Definition Spread */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FIXED_INCOME: /* Md Instrument Definition Fixed Income */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_REPO: /* Md Instrument Definition Repo */
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_REFRESH_TOP_ORDERS: /* Snapshot Refresh Top Orders */
    case GLOBEX_MDP3_TEMPLATE_ID_SECURITY_STATUS_WORKUP: /* Security Status Workup */
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP: /* Snapshot Full Refresh Tcp */
    case GLOBEX_MDP3_TEMPLATE_ID_COLLATERAL_MARKET_VALUE: /* Collateral Market Value */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FX: /* Md Instrument Definition Fx */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LONG_QTY: /* Md Incremental Refresh Book Long Qty */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LONG_QTY: /* Md Incremental Refresh Trade Summary Long Qty */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_VOLUME_LONG_QTY: /* Md Incremental Refresh Volume Long Qty */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LONG_QTY: /* Md Incremental Refresh Session Statistics Long Qty */
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_TCP_LONG_QTY: /* Snapshot Full Refresh Tcp Long Qty */
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LONG_QTY: /* Snapshot Full Refresh Long Qty */
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_REJECT: /* Negotiation Reject */
    case GLOBEX_MDP3_TEMPLATE_ID_NEGOTIATION_RESPONSE: /* Negotiation Response */
    case GLOBEX_MDP3_TEMPLATE_ID_TERMINATE: /* Terminate */
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_ACK: /* Request Ack */
    case GLOBEX_MDP3_TEMPLATE_ID_REQUEST_REJECT: /* Request Reject */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_FUTURE_LEGACY: /* Md Instrument Definition Future Legacy */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_SPREAD_LEGACY: /* Md Instrument Definition Spread Legacy */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_BOOK_LEGACY: /* Md Incremental Refresh Book Legacy */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_DAILY_STATISTICS_LEGACY: /* Md Incremental Refresh Daily Statistics Legacy */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_LIMITS_BANDING_LEGACY: /* Md Incremental Refresh Limits Banding Legacy */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_SESSION_STATISTICS_LEGACY: /* Md Incremental Refresh Session Statistics Legacy */
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_LEGACY: /* Snapshot Full Refresh Legacy */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INSTRUMENT_DEFINITION_OPTION_LEGACY: /* Md Instrument Definition Option Legacy */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE_SUMMARY_LEGACY: /* Md Incremental Refresh Trade Summary Legacy */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_ORDER_BOOK_LEGACY: /* Md Incremental Refresh Order Book Legacy */
    case GLOBEX_MDP3_TEMPLATE_ID_SNAPSHOT_FULL_REFRESH_ORDER_BOOK_LEGACY: /* Snapshot Full Refresh Order Book Legacy */
    case GLOBEX_MDP3_TEMPLATE_ID_MD_INCREMENTAL_REFRESH_TRADE: /* Md Incremental Refresh Trade */
        return true;
    }

    return false;
}

/* Does the frame pass every test of Server Tcp Packet? */
static bool
globex_mdp3_server_tcp_packet_heur_accepts(tvbuff_t *tvb, packet_info *pinfo _U_)
{
    if (!globex_mdp3_server_tcp_packet_heur_header(tvb)) {
        return false;
    }

    if (!globex_mdp3_server_tcp_packet_heur_identifier(tvb)) {
        return false;
    }

    if (!globex_mdp3_server_tcp_packet_heur_frame(tvb)) {
        return false;
    }

    if (!globex_mdp3_server_tcp_packet_heur_fingerprint(tvb)) {
        return false;
    }

    return true;
}

/* Recognize the protocol by the port it travels on */
static bool
dissect_globex_mdp3_udp_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    if (tvb_captured_length(tvb) < GLOBEX_MDP3_MINIMUM_SIZE) {
        return false;
    }

    if (!globex_mdp3_udp_packet_heur_accepts(tvb, pinfo)) {
        return false;
    }

    dissect_globex_mdp3(tvb, pinfo, tree, data);

    return true;
}

/* Recognize the protocol by content, by the side of the sender's
   connection role, the other side may have sent the conversation's first frame */
static bool
dissect_globex_mdp3_tcp_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    if (tvb_captured_length(tvb) < GLOBEX_MDP3_MINIMUM_SIZE) {
        return false;
    }

    bool (*first)(tvbuff_t *, packet_info *) = globex_mdp3_client_tcp_packet_heur_accepts;
    bool (*second)(tvbuff_t *, packet_info *) = globex_mdp3_server_tcp_packet_heur_accepts;

    if (globex_mdp3_role(pinfo) == GLOBEX_MDP3_ROLE_ACCEPTOR) {
        first = second;
        second = globex_mdp3_client_tcp_packet_heur_accepts;
    }

    if (first(tvb, pinfo)) {
        dissect_globex_mdp3(tvb, pinfo, tree, data);
        return true;
    }

    globex_mdp3_swap(pinfo);

    if (second(tvb, pinfo)) {
        dissect_globex_mdp3(tvb, pinfo, tree, data);
        return true;
    }

    globex_mdp3_swap(pinfo);

    return false;
}

/*
 * Globex Mdp3 Registration
 */

void
proto_register_globex_mdp3(void)
{
    static hf_register_info hf[] = {

        /* Fields */
        { &hf_globex_mdp3_access_key_id,
            { "Access Key Id",
              "globex.mdp3.accesskeyid",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Contains the AccessKeyID assigned to this session on this port",
              HFILL } },
        { &hf_globex_mdp3_aggressor_indicator,
            { "Aggressor Indicator",
              "globex.mdp3.aggressorindicator",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_aggressor_indicator),
              0x0,
              "Aggressor Indicator 1=Aggressor Order 0=Passive Order",
              HFILL } },
        { &hf_globex_mdp3_aggressor_side,
            { "Aggressor Side",
              "globex.mdp3.aggressorside",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_aggressor_side),
              0x0,
              "Indicates which side is the aggressor or if there is no aggressor",
              HFILL } },
        { &hf_globex_mdp3_alt_min_price_increment,
            { "Alt Min Price Increment",
              "globex.mdp3.altminpriceincrement",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "New sub-tick which is only available for order entry when certain conditions are met, tick value which corresponds to the Alt Min Quote Life",
              HFILL } },
        { &hf_globex_mdp3_alt_min_quote_life,
            { "Alt Min Quote Life",
              "globex.mdp3.altminquotelife",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_4294967295),
              0x0,
              "MQL duration in number of microseconds applied to orders at AltMinPriceIncrement",
              HFILL } },
        { &hf_globex_mdp3_alt_price_increment_constraint,
            { "Alt Price Increment Constraint",
              "globex.mdp3.altpriceincrementconstraint",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Minimum price offset better than the best Standard Tick order for an order to be allowed into the market",
              HFILL } },
        { &hf_globex_mdp3_appl_id,
            { "Appl Id",
              "globex.mdp3.applid",
              FT_INT16,
              BASE_DEC,
              NULL,
              0x0,
              "The channel ID as defined in the XML Configuration file",
              HFILL } },
        { &hf_globex_mdp3_asset,
            { "Asset",
              "globex.mdp3.asset",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Product Code within Security Group specified",
              HFILL } },
        { &hf_globex_mdp3_block_length,
            { "Block Length",
              "globex.mdp3.blocklength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_broken_date_end,
            { "Broken Date End",
              "globex.mdp3.brokendateend",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "End date of a broken date period",
              HFILL } },
        { &hf_globex_mdp3_broken_date_guid,
            { "Broken Date Guid",
              "globex.mdp3.brokendateguid",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "External unique broken date Instrument ID",
              HFILL } },
        { &hf_globex_mdp3_broken_date_security_id,
            { "Broken Date Security Id",
              "globex.mdp3.brokendatesecurityid",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "Broken date Instrument Globex Security ID",
              HFILL } },
        { &hf_globex_mdp3_broken_date_start,
            { "Broken Date Start",
              "globex.mdp3.brokendatestart",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Start date of a broken date period",
              HFILL } },
        { &hf_globex_mdp3_broken_date_term_type,
            { "Broken Date Term Type",
              "globex.mdp3.brokendatetermtype",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_255),
              0x0,
              "Optionally used in tailor made repo contracts and defines the type of broken dates as requested by trader. Null = Not applicable, 0 = Custom, 1 = Quarterly, 2 = Monthly",
              HFILL } },
        { &hf_globex_mdp3_cfi_code,
            { "Cfi Code",
              "globex.mdp3.cficode",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "ISO standard instrument categorization code",
              HFILL } },
        { &hf_globex_mdp3_cleared_volume,
            { "Cleared Volume",
              "globex.mdp3.clearedvolume",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_2147483647),
              0x0,
              "The total cleared volume of instrument traded during the prior trading session.",
              HFILL } },
        { &hf_globex_mdp3_collateral_market_price,
            { "Collateral Market Price",
              "globex.mdp3.collateralmarketprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64),
              0x0,
              "Market price of the collateral, either from external market sources or a result of trading activity on the platform. Clean price",
              HFILL } },
        { &hf_globex_mdp3_contract_multiplier,
            { "Contract Multiplier",
              "globex.mdp3.contractmultiplier",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_2147483647),
              0x0,
              "Number of deliverable units per instrument, e.g., peak days in maturity month or number of calendar days in maturity month",
              HFILL } },
        { &hf_globex_mdp3_contract_multiplier_unit,
            { "Contract Multiplier Unit",
              "globex.mdp3.contractmultiplierunit",
              FT_INT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_127),
              0x0,
              "Indicates the type of multiplier being applied to the product. Optionally used in combination with tag 231-ContractMultiplier",
              HFILL } },
        { &hf_globex_mdp3_country_of_issue,
            { "Country Of Issue",
              "globex.mdp3.countryofissue",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Country of Origin, ISO alpha-2 country code",
              HFILL } },
        { &hf_globex_mdp3_coupon_day_count,
            { "Coupon Day Count",
              "globex.mdp3.coupondaycount",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "The day count convention used in interest calculations for a bond or an interest bearing security",
              HFILL } },
        { &hf_globex_mdp3_coupon_frequency_period,
            { "Coupon Frequency Period",
              "globex.mdp3.couponfrequencyperiod",
              FT_UINT16,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_65535),
              0x0,
              "Time unit multiplier for the frequency of the bond's coupon payment",
              HFILL } },
        { &hf_globex_mdp3_coupon_frequency_unit,
            { "Coupon Frequency Unit",
              "globex.mdp3.couponfrequencyunit",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Time unit associated with the frequency of the bond's coupon payment",
              HFILL } },
        { &hf_globex_mdp3_coupon_rate,
            { "Coupon Rate",
              "globex.mdp3.couponrate",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "The rate of interest that, when multiplied by the principal, par value, or face value of a bond, provides the currency amount of the periodic interest payment",
              HFILL } },
        { &hf_globex_mdp3_currency,
            { "Currency",
              "globex.mdp3.currency",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Identifies currency used for price",
              HFILL } },
        { &hf_globex_mdp3_current_chunk,
            { "Current Chunk",
              "globex.mdp3.currentchunk",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Chunk sequence",
              HFILL } },
        { &hf_globex_mdp3_dated_date,
            { "Dated Date",
              "globex.mdp3.dateddate",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_day,
            { "Day",
              "globex.mdp3.day",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_255),
              0x0,
              "DD",
              HFILL } },
        { &hf_globex_mdp3_decay_quantity,
            { "Decay Quantity",
              "globex.mdp3.decayquantity",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_2147483647),
              0x0,
              "Indicates the quantity that a contract will decay daily by once the decay start date is reached",
              HFILL } },
        { &hf_globex_mdp3_decay_start_date,
            { "Decay Start Date",
              "globex.mdp3.decaystartdate",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Indicates the date at which a decaying contract will begin to decay",
              HFILL } },
        { &hf_globex_mdp3_dirty_price,
            { "Dirty Price",
              "globex.mdp3.dirtyprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64),
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_display_factor,
            { "Display Factor",
              "globex.mdp3.displayfactor",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64),
              0x0,
              "Contains the multiplier to convert the CME Globex display price to the conventional price",
              HFILL } },
        { &hf_globex_mdp3_display_factor_v19,
            { "Display Factor",
              "globex.mdp3.displayfactor",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_7_64),
              0x0,
              "Contains the multiplier to convert the CME Globex display price to the conventional price",
              HFILL } },
        { &hf_globex_mdp3_display_factor_ex,
            { "Display Factor Ex",
              "globex.mdp3.displayfactorex",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64),
              0x0,
              "Contains the multiplier to convert the CME Globex display price to the conventional price",
              HFILL } },
        { &hf_globex_mdp3_encoding_type,
            { "Encoding Type",
              "globex.mdp3.encodingtype",
              FT_UINT16,
              BASE_DEC,
              VALS(globex_mdp3_encoding_type_vals),
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_end_date,
            { "End Date",
              "globex.mdp3.enddate",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "End date of a financing deal, i.e. the date the seller reimburses the buyer and takes back control of the collateral",
              HFILL } },
        { &hf_globex_mdp3_error_codes,
            { "Error Codes",
              "globex.mdp3.errorcodes",
              FT_UINT8,
              BASE_DEC,
              VALS(globex_mdp3_error_codes_vals),
              0x0,
              "Error code for reject reason",
              HFILL } },
        { &hf_globex_mdp3_event_time,
            { "Event Time",
              "globex.mdp3.eventtime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Date and Time of instument Activation or Expiration event sent as number of nanoseconds since Unix epoch",
              HFILL } },
        { &hf_globex_mdp3_event_type,
            { "Event Type",
              "globex.mdp3.eventtype",
              FT_UINT8,
              BASE_DEC,
              VALS(globex_mdp3_event_type_vals),
              0x0,
              "Code to represent the type of event",
              HFILL } },
        { &hf_globex_mdp3_financial_instrument_full_name,
            { "Financial Instrument Full Name",
              "globex.mdp3.financialinstrumentfullname",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Long name of the instrument",
              HFILL } },
        { &hf_globex_mdp3_firm,
            { "Firm",
              "globex.mdp3.firm",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Firm ID",
              HFILL } },
        { &hf_globex_mdp3_fix_rate_local_time,
            { "Fix Rate Local Time",
              "globex.mdp3.fixratelocaltime",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Fixing Rate Local Time, denoted in HH:MM:SS format",
              HFILL } },
        { &hf_globex_mdp3_fix_rate_local_time_zone,
            { "Fix Rate Local Time Zone",
              "globex.mdp3.fixratelocaltimezone",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Fixing Rate Local Time Zone corresponding to Fixing Local Time.",
              HFILL } },
        { &hf_globex_mdp3_flow_schedule_type,
            { "Flow Schedule Type",
              "globex.mdp3.flowscheduletype",
              FT_INT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_127),
              0x0,
              "The schedule according to which the electricity is delivered in a physical contract, or priced in a financial contract. Specifies whether the contract is defined according to the Easter Peak, Eastern Off-Peak, Western Peak or Western Off-Peak.",
              HFILL } },
        { &hf_globex_mdp3_fx_benchmark_rate_fix,
            { "Fx Benchmark Rate Fix",
              "globex.mdp3.fxbenchmarkratefix",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Fixing Rate Description",
              HFILL } },
        { &hf_globex_mdp3_fx_currency_symbol,
            { "Fx Currency Symbol",
              "globex.mdp3.fxcurrencysymbol",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Base/Local. Denotes the currency pair in CCY1/CCY2 convention",
              HFILL } },
        { &hf_globex_mdp3_fx_min_lot_size,
            { "Fx Min Lot Size",
              "globex.mdp3.fxminlotsize",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "For FX instruments in the repeating group with Tag 1093-LotType=2, Tag 1231-MinLotSize provides a Regular Amount - a default order size on the Workstation screen. With tag 1093-LotType= 5, Tag 1231-MinLotSize value represents standard min order qty increment. With tag 1093-LotType=6 tag 1231-MinLotSize contains SizePriorityQty for instruments trading with Match Algorithm = P (Size Priority)",
              HFILL } },
        { &hf_globex_mdp3_halt_reason,
            { "Halt Reason",
              "globex.mdp3.haltreason",
              FT_UINT8,
              BASE_DEC,
              VALS(globex_mdp3_halt_reason_vals),
              0x0,
              "Identifies the reason for the status change",
              HFILL } },
        { &hf_globex_mdp3_heart_bt_int,
            { "Heart Bt Int",
              "globex.mdp3.heartbtint",
              FT_INT8,
              BASE_DEC,
              NULL,
              0x0,
              "Heartbeat interval (seconds)",
              HFILL } },
        { &hf_globex_mdp3_high_limit_price,
            { "High Limit Price",
              "globex.mdp3.highlimitprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Upper price threshold for the instrument",
              HFILL } },
        { &hf_globex_mdp3_high_limit_price_v19,
            { "High Limit Price",
              "globex.mdp3.highlimitprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_7_64_nullable),
              0x0,
              "Allowable high limit price for the trading day",
              HFILL } },
        { &hf_globex_mdp3_high_limit_price_ex,
            { "High Limit Price Ex",
              "globex.mdp3.highlimitpriceex",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Upper price threshold for the instrument",
              HFILL } },
        { &hf_globex_mdp3_hmac_signature,
            { "Hmac Signature",
              "globex.mdp3.hmacsignature",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Contains the HMAC signature",
              HFILL } },
        { &hf_globex_mdp3_instrument_guid,
            { "Instrument Guid",
              "globex.mdp3.instrumentguid",
              FT_UINT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint64_18446744073709551615),
              0x0,
              "External unique instrument ID",
              HFILL } },
        { &hf_globex_mdp3_intervening_days,
            { "Intervening Days",
              "globex.mdp3.interveningdays",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "For SPOT, number of business days between trade date and value (settlement) date. For NDF, number of business days between NDF valuation (fixing) and settlement",
              HFILL } },
        { &hf_globex_mdp3_issue_date,
            { "Issue Date",
              "globex.mdp3.issuedate",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_issuer,
            { "Issuer",
              "globex.mdp3.issuer",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Name of security issuer or the Legal Entity Identifier (LEI - the International ISO standard 17442)",
              HFILL } },
        { &hf_globex_mdp3_last_msg_seq_num_processed,
            { "Last Msg Seq Num Processed",
              "globex.mdp3.lastmsgseqnumprocessed",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Sequence number of the last Incremental feed packet processed. This value is used to synchronize the snapshot loop with the real-time feed",
              HFILL } },
        { &hf_globex_mdp3_last_qty,
            { "Last Qty",
              "globex.mdp3.lastqty",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "Quantity bought or sold on this last fill",
              HFILL } },
        { &hf_globex_mdp3_last_update_time,
            { "Last Update Time",
              "globex.mdp3.lastupdatetime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "UTC Date and time of last Security Definition add, update or delete on a given Market Data channel",
              HFILL } },
        { &hf_globex_mdp3_leg_option_delta,
            { "Leg Option Delta",
              "globex.mdp3.legoptiondelta",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_4_32_nullable),
              0x0,
              "Delta used to calculate the quantity of futures used to cover the option or option strategy",
              HFILL } },
        { &hf_globex_mdp3_leg_price,
            { "Leg Price",
              "globex.mdp3.legprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Price for the future leg of a UDS Covered instrument",
              HFILL } },
        { &hf_globex_mdp3_leg_price_v19,
            { "Leg Price",
              "globex.mdp3.legprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_7_64_nullable),
              0x0,
              "Price for the future leg of a UDS Covered instrument",
              HFILL } },
        { &hf_globex_mdp3_leg_price_ex,
            { "Leg Price Ex",
              "globex.mdp3.legpriceex",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Price for the future leg of a UDS Covered instrument",
              HFILL } },
        { &hf_globex_mdp3_leg_ratio_qty,
            { "Leg Ratio Qty",
              "globex.mdp3.legratioqty",
              FT_INT8,
              BASE_DEC,
              NULL,
              0x0,
              "Leg ratio of quantity for this individual leg relative to the entire multi-leg instrument",
              HFILL } },
        { &hf_globex_mdp3_leg_security_id,
            { "Leg Security Id",
              "globex.mdp3.legsecurityid",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_leg_side,
            { "Leg Side",
              "globex.mdp3.legside",
              FT_UINT8,
              BASE_DEC,
              VALS(globex_mdp3_leg_side_vals),
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_logout_text,
            { "Logout Text",
              "globex.mdp3.logouttext",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Free format text string. May include logout confirmation or reason for logout",
              HFILL } },
        { &hf_globex_mdp3_lot_type,
            { "Lot Type",
              "globex.mdp3.lottype",
              FT_INT8,
              BASE_DEC,
              NULL,
              0x0,
              "This tag is required to interpret the value in tag 1231-MinLotSize",
              HFILL } },
        { &hf_globex_mdp3_low_limit_price,
            { "Low Limit Price",
              "globex.mdp3.lowlimitprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Lower price threshold for the instrument",
              HFILL } },
        { &hf_globex_mdp3_low_limit_price_v19,
            { "Low Limit Price",
              "globex.mdp3.lowlimitprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_7_64_nullable),
              0x0,
              "Allowable low limit price for the trading day",
              HFILL } },
        { &hf_globex_mdp3_low_limit_price_ex,
            { "Low Limit Price Ex",
              "globex.mdp3.lowlimitpriceex",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Lower price threshold for the instrument",
              HFILL } },
        { &hf_globex_mdp3_main_fraction,
            { "Main Fraction",
              "globex.mdp3.mainfraction",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_255),
              0x0,
              "Price Denominator of Main Fraction",
              HFILL } },
        { &hf_globex_mdp3_market_depth,
            { "Market Depth",
              "globex.mdp3.marketdepth",
              FT_INT8,
              BASE_DEC,
              NULL,
              0x0,
              "Book depth",
              HFILL } },
        { &hf_globex_mdp3_market_segment_id,
            { "Market Segment Id",
              "globex.mdp3.marketsegmentid",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x0,
              "Identifies the market segment, populated for all CME Globex instruments",
              HFILL } },
        { &hf_globex_mdp3_market_set,
            { "Market Set",
              "globex.mdp3.marketset",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Market Set defines the bilateral relationship and Self Match Prevention configuration for eligible markets",
              HFILL } },
        { &hf_globex_mdp3_match_algorithm,
            { "Match Algorithm",
              "globex.mdp3.matchalgorithm",
              FT_CHAR,
              BASE_HEX,
              NULL,
              0x0,
              "Matching algorithm",
              HFILL } },
        { &hf_globex_mdp3_maturity_date,
            { "Maturity Date",
              "globex.mdp3.maturitydate",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_max_bid_ask_constraint,
            { "Max Bid Ask Constraint",
              "globex.mdp3.maxbidaskconstraint",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Maximum bid/ask spread for which sub-tick orders will be accepted (Sub tick orders will be rejected if bid/ask spread is greater than this value)",
              HFILL } },
        { &hf_globex_mdp3_max_no_of_substitutions,
            { "Max No Of Substitutions",
              "globex.mdp3.maxnoofsubstitutions",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x0,
              "Max number of substitutions allowed. The value of 0 indicates that substitutions are not allowed",
              HFILL } },
        { &hf_globex_mdp3_max_price_discretion_offset,
            { "Max Price Discretion Offset",
              "globex.mdp3.maxpricediscretionoffset",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64),
              0x0,
              "Max allowed discretionary offset from Limit order price. When the value in this field = 0, discretionary price cannot be submitted for the instrument",
              HFILL } },
        { &hf_globex_mdp3_max_price_variation,
            { "Max Price Variation",
              "globex.mdp3.maxpricevariation",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Differential value for price banding",
              HFILL } },
        { &hf_globex_mdp3_max_price_variation_v19,
            { "Max Price Variation",
              "globex.mdp3.maxpricevariation",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_7_64_nullable),
              0x0,
              "Differential value for price banding.",
              HFILL } },
        { &hf_globex_mdp3_max_price_variation_ex,
            { "Max Price Variation Ex",
              "globex.mdp3.maxpricevariationex",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Differential value for price banding",
              HFILL } },
        { &hf_globex_mdp3_max_trade_vol,
            { "Max Trade Vol",
              "globex.mdp3.maxtradevol",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "The maximum trading volume for a security",
              HFILL } },
        { &hf_globex_mdp3_md_display_qty,
            { "Md Display Qty",
              "globex.mdp3.mddisplayqty",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "Visible order qty",
              HFILL } },
        { &hf_globex_mdp3_md_display_qty_optional,
            { "Md Display Qty Optional",
              "globex.mdp3.mddisplayqtyoptional",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_2147483647),
              0x0,
              "Visible qty of order",
              HFILL } },
        { &hf_globex_mdp3_md_entry_px,
            { "Md Entry Px",
              "globex.mdp3.mdentrypx",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_7_64),
              0x0,
              "Market Data entry price",
              HFILL } },
        { &hf_globex_mdp3_md_entry_px_ex,
            { "Md Entry Px Ex",
              "globex.mdp3.mdentrypxex",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64),
              0x0,
              "Trade price",
              HFILL } },
        { &hf_globex_mdp3_md_entry_px_optional,
            { "Md Entry Px Optional",
              "globex.mdp3.mdentrypxoptional",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_7_64_nullable),
              0x0,
              "Market Data entry price",
              HFILL } },
        { &hf_globex_mdp3_md_entry_px_optional_ex,
            { "Md Entry Px Optional Ex",
              "globex.mdp3.mdentrypxoptionalex",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Workup price",
              HFILL } },
        { &hf_globex_mdp3_md_entry_size,
            { "Md Entry Size",
              "globex.mdp3.mdentrysize",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "Consolidated trade quantity, notional",
              HFILL } },
        { &hf_globex_mdp3_md_entry_size_v18,
            { "Md Entry Size",
              "globex.mdp3.mdentrysize",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "Trade quantity",
              HFILL } },
        { &hf_globex_mdp3_md_entry_size_optional,
            { "Md Entry Size Optional",
              "globex.mdp3.mdentrysizeoptional",
              FT_UINT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint64_18446744073709551615),
              0x0,
              "Aggregate booked qty at price level, notional",
              HFILL } },
        { &hf_globex_mdp3_md_entry_size_optional_v18,
            { "Md Entry Size Optional",
              "globex.mdp3.mdentrysizeoptional",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_2147483647),
              0x0,
              "Market Data entry size",
              HFILL } },
        { &hf_globex_mdp3_md_entry_size_short,
            { "Md Entry Size Short",
              "globex.mdp3.mdentrysizeshort",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "Cumulative traded volume",
              HFILL } },
        { &hf_globex_mdp3_md_entry_size_short_optional,
            { "Md Entry Size Short Optional",
              "globex.mdp3.mdentrysizeshortoptional",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_2147483647),
              0x0,
              "Market Data entry size",
              HFILL } },
        { &hf_globex_mdp3_md_entry_type,
            { "Md Entry Type",
              "globex.mdp3.mdentrytype",
              FT_CHAR,
              BASE_HEX,
              VALS(globex_mdp3_md_entry_type_vals),
              0x0,
              "Market Data entry type",
              HFILL } },
        { &hf_globex_mdp3_md_entry_type_book,
            { "Md Entry Type Book",
              "globex.mdp3.mdentrytypebook",
              FT_CHAR,
              BASE_HEX,
              VALS(globex_mdp3_md_entry_type_book_vals),
              0x0,
              "Market Data entry type",
              HFILL } },
        { &hf_globex_mdp3_md_entry_type_daily_statistics,
            { "Md Entry Type Daily Statistics",
              "globex.mdp3.mdentrytypedailystatistics",
              FT_CHAR,
              BASE_HEX,
              VALS(globex_mdp3_md_entry_type_daily_statistics_vals),
              0x0,
              "Market Data entry type",
              HFILL } },
        { &hf_globex_mdp3_md_entry_type_statistics,
            { "Md Entry Type Statistics",
              "globex.mdp3.mdentrytypestatistics",
              FT_CHAR,
              BASE_HEX,
              VALS(globex_mdp3_md_entry_type_statistics_vals),
              0x0,
              "Market Data entry type",
              HFILL } },
        { &hf_globex_mdp3_md_feed_type,
            { "Md Feed Type",
              "globex.mdp3.mdfeedtype",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Describes a class of service for a given data feed. GBX- Real Book, GBI-Implied Book",
              HFILL } },
        { &hf_globex_mdp3_md_order_priority,
            { "Md Order Priority",
              "globex.mdp3.mdorderpriority",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "Order priority for execution on the order book",
              HFILL } },
        { &hf_globex_mdp3_md_order_priority_v19,
            { "Md Order Priority",
              "globex.mdp3.mdorderpriority",
              FT_UINT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint64_18446744073709551615),
              0x0,
              "Order priority for execution on the order book",
              HFILL } },
        { &hf_globex_mdp3_md_order_priority_optional,
            { "Md Order Priority Optional",
              "globex.mdp3.mdorderpriorityoptional",
              FT_UINT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint64_18446744073709551615),
              0x0,
              "Order priority for execution on the order book",
              HFILL } },
        { &hf_globex_mdp3_md_price_level,
            { "Md Price Level",
              "globex.mdp3.mdpricelevel",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x0,
              "Aggregate book level",
              HFILL } },
        { &hf_globex_mdp3_md_price_level_optional,
            { "Md Price Level Optional",
              "globex.mdp3.mdpriceleveloptional",
              FT_INT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_127),
              0x0,
              "Aggregate book position",
              HFILL } },
        { &hf_globex_mdp3_md_price_level_unsigned_optional,
            { "Md Price Level Unsigned Optional",
              "globex.mdp3.mdpricelevelunsignedoptional",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_255),
              0x0,
              "Aggregate book level",
              HFILL } },
        { &hf_globex_mdp3_md_req_id,
            { "Md Req Id",
              "globex.mdp3.mdreqid",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Unique identifier for Market Data Request. Must be unique per session so it can be referenced in Request Ack or Request Reject responses from the exchange",
              HFILL } },
        { &hf_globex_mdp3_md_req_id_optional,
            { "Md Req Id Optional",
              "globex.mdp3.mdreqidoptional",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_4294967295),
              0x0,
              "Unique identifier for Market Data Request",
              HFILL } },
        { &hf_globex_mdp3_md_req_id_status,
            { "Md Req Id Status",
              "globex.mdp3.mdreqidstatus",
              FT_UINT8,
              BASE_DEC,
              VALS(globex_mdp3_md_req_id_status_vals),
              0x0,
              "Status of the request acknowledgement",
              HFILL } },
        { &hf_globex_mdp3_md_req_rej_reason,
            { "Md Req Rej Reason",
              "globex.mdp3.mdreqrejreason",
              FT_UINT8,
              BASE_DEC,
              VALS(globex_mdp3_md_req_rej_reason_vals),
              0x0,
              "Market Data Request Reject reason code",
              HFILL } },
        { &hf_globex_mdp3_md_security_trading_status,
            { "Md Security Trading Status",
              "globex.mdp3.mdsecuritytradingstatus",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_md_security_trading_status),
              0x0,
              "Identifies the current trading state of the instrument",
              HFILL } },
        { &hf_globex_mdp3_md_stream_id,
            { "Md Stream Id",
              "globex.mdp3.mdstreamid",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_md_stream_id),
              0x0,
              "Source of the Clean Price",
              HFILL } },
        { &hf_globex_mdp3_md_trade_entry,
            { "Md Trade Entry",
              "globex.mdp3.mdtradeentry",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Market Data Trade Entry ID",
              HFILL } },
        { &hf_globex_mdp3_md_trade_entry_id,
            { "Md Trade Entry Id",
              "globex.mdp3.mdtradeentryid",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_4294967295),
              0x0,
              "Market Data Trade entry ID",
              HFILL } },
        { &hf_globex_mdp3_md_trade_entry_optional,
            { "Md Trade Entry Optional",
              "globex.mdp3.mdtradeentryoptional",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_4294967295),
              0x0,
              "Market Data Trade entry ID",
              HFILL } },
        { &hf_globex_mdp3_md_update_action,
            { "Md Update Action",
              "globex.mdp3.mdupdateaction",
              FT_UINT8,
              BASE_DEC,
              VALS(globex_mdp3_md_update_action_vals),
              0x0,
              "Market Data update action",
              HFILL } },
        { &hf_globex_mdp3_message_sequence_number,
            { "Message Sequence Number",
              "globex.mdp3.messagesequencenumber",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Packet Sequence Number",
              HFILL } },
        { &hf_globex_mdp3_message_size,
            { "Message Size",
              "globex.mdp3.messagesize",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_min_cab_price,
            { "Min Cab Price",
              "globex.mdp3.mincabprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Defines cabinet price for outright options products",
              HFILL } },
        { &hf_globex_mdp3_min_cab_price_v19,
            { "Min Cab Price",
              "globex.mdp3.mincabprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_7_64_nullable),
              0x0,
              "Defines cabinet price for outright options products",
              HFILL } },
        { &hf_globex_mdp3_min_cab_price_ex,
            { "Min Cab Price Ex",
              "globex.mdp3.mincabpriceex",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Defines cabinet price for outright options products",
              HFILL } },
        { &hf_globex_mdp3_min_lot_size,
            { "Min Lot Size",
              "globex.mdp3.minlotsize",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_4_32_nullable),
              0x0,
              "Minimum quantity accepted for order entry. If tag 1093-LotType=4, this value is the minimum quantity for order entry expressed in the applicable units, specified in tag 996-UnitOfMeasure, e.g. megawatts",
              HFILL } },
        { &hf_globex_mdp3_min_price_increment,
            { "Min Price Increment",
              "globex.mdp3.minpriceincrement",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_7_64),
              0x0,
              "Minimum constant tick for the instrument, sent only if instrument is non-VTT (Variable Tick table) eligible",
              HFILL } },
        { &hf_globex_mdp3_min_price_increment_amount,
            { "Min Price Increment Amount",
              "globex.mdp3.minpriceincrementamount",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Monetary value equivalent to the minimum price fluctuation",
              HFILL } },
        { &hf_globex_mdp3_min_price_increment_amount_v19,
            { "Min Price Increment Amount",
              "globex.mdp3.minpriceincrementamount",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_7_64_nullable),
              0x0,
              "Monetary value equivalent to the minimum price fluctuation",
              HFILL } },
        { &hf_globex_mdp3_min_price_increment_amount_ex,
            { "Min Price Increment Amount Ex",
              "globex.mdp3.minpriceincrementamountex",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Monetary value equivalent to the minimum price fluctuation",
              HFILL } },
        { &hf_globex_mdp3_min_price_increment_ex,
            { "Min Price Increment Ex",
              "globex.mdp3.minpriceincrementex",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64),
              0x0,
              "Minimum constant tick for the instrument, sent only if instrument is non-VTT (Variable Tick table) eligible",
              HFILL } },
        { &hf_globex_mdp3_min_price_increment_optional,
            { "Min Price Increment Optional",
              "globex.mdp3.minpriceincrementoptional",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_7_64_nullable),
              0x0,
              "Minimum constant tick for the instrument",
              HFILL } },
        { &hf_globex_mdp3_min_price_increment_optional_ex,
            { "Min Price Increment Optional Ex",
              "globex.mdp3.minpriceincrementoptionalex",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Minimum constant tick for the instrument",
              HFILL } },
        { &hf_globex_mdp3_min_quote_life,
            { "Min Quote Life",
              "globex.mdp3.minquotelife",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Minimum Quote Life in number of microseconds",
              HFILL } },
        { &hf_globex_mdp3_min_trade_vol,
            { "Min Trade Vol",
              "globex.mdp3.mintradevol",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "The minimum trading volume for a security",
              HFILL } },
        { &hf_globex_mdp3_money_or_par,
            { "Money Or Par",
              "globex.mdp3.moneyorpar",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_money_or_par),
              0x0,
              "Money or Par indicates if the GC is filled by par amount or by money amount",
              HFILL } },
        { &hf_globex_mdp3_month,
            { "Month",
              "globex.mdp3.month",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_255),
              0x0,
              "MM",
              HFILL } },
        { &hf_globex_mdp3_no_chunks,
            { "No Chunks",
              "globex.mdp3.nochunks",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Total number of packets that constitutes a single instrument order book",
              HFILL } },
        { &hf_globex_mdp3_num_in_group,
            { "Num In Group",
              "globex.mdp3.numingroup",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_number_of_orders,
            { "Number Of Orders",
              "globex.mdp3.numberoforders",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "The total number of real orders per instrument that participated in a match step within a match event",
              HFILL } },
        { &hf_globex_mdp3_number_of_orders_v18,
            { "Number Of Orders",
              "globex.mdp3.numberoforders",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_2147483647),
              0x0,
              "In Book entry - aggregate number of orders at given price level",
              HFILL } },
        { &hf_globex_mdp3_number_of_orders_optional,
            { "Number Of Orders Optional",
              "globex.mdp3.numberofordersoptional",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_2147483647),
              0x0,
              "In Book entry - aggregate number of orders at given price level",
              HFILL } },
        { &hf_globex_mdp3_open_close_settl_flag,
            { "Open Close Settl Flag",
              "globex.mdp3.openclosesettlflag",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_open_close_settl_flag),
              0x0,
              "Flag describing IOP and Open Price entries",
              HFILL } },
        { &hf_globex_mdp3_open_interest_qty,
            { "Open Interest Qty",
              "globex.mdp3.openinterestqty",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_2147483647),
              0x0,
              "The total open interest for the market at the close of the prior trading session.",
              HFILL } },
        { &hf_globex_mdp3_order_id,
            { "Order Id",
              "globex.mdp3.orderid",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "Unique Order ID",
              HFILL } },
        { &hf_globex_mdp3_order_id_optional,
            { "Order Id Optional",
              "globex.mdp3.orderidoptional",
              FT_UINT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint64_18446744073709551615),
              0x0,
              "Order ID",
              HFILL } },
        { &hf_globex_mdp3_order_qty,
            { "Order Qty",
              "globex.mdp3.orderqty",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_2147483647),
              0x0,
              "Quantity requested",
              HFILL } },
        { &hf_globex_mdp3_order_update_action,
            { "Order Update Action",
              "globex.mdp3.orderupdateaction",
              FT_UINT8,
              BASE_DEC,
              VALS(globex_mdp3_order_update_action_vals),
              0x0,
              "Order book update action to be applied to the order referenced by OrderID",
              HFILL } },
        { &hf_globex_mdp3_original_contract_size,
            { "Original Contract Size",
              "globex.mdp3.originalcontractsize",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_2147483647),
              0x0,
              "Fixed contract value assigned to each product",
              HFILL } },
        { &hf_globex_mdp3_packet_sequence_number,
            { "Packet Sequence Number",
              "globex.mdp3.packetsequencenumber",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_padding_1,
            { "Padding 1",
              "globex.mdp3.padding1",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "1 bytes padding",
              HFILL } },
        { &hf_globex_mdp3_padding_2,
            { "Padding 2",
              "globex.mdp3.padding2",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "2 bytes padding",
              HFILL } },
        { &hf_globex_mdp3_padding_3,
            { "Padding 3",
              "globex.mdp3.padding3",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "3 bytes padding",
              HFILL } },
        { &hf_globex_mdp3_padding_4,
            { "Padding 4",
              "globex.mdp3.padding4",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "4 bytes padding",
              HFILL } },
        { &hf_globex_mdp3_padding_5,
            { "Padding 5",
              "globex.mdp3.padding5",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "5 bytes padding",
              HFILL } },
        { &hf_globex_mdp3_padding_6,
            { "Padding 6",
              "globex.mdp3.padding6",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "6 bytes padding",
              HFILL } },
        { &hf_globex_mdp3_padding_7,
            { "Padding 7",
              "globex.mdp3.padding7",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "7 bytes padding",
              HFILL } },
        { &hf_globex_mdp3_par_value,
            { "Par Value",
              "globex.mdp3.parvalue",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_party_role_clearing_org,
            { "Party Role Clearing Org",
              "globex.mdp3.partyroleclearingorg",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Clearing organization",
              HFILL } },
        { &hf_globex_mdp3_price_display_format,
            { "Price Display Format",
              "globex.mdp3.pricedisplayformat",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_255),
              0x0,
              "Number of decimals in fractional display price",
              HFILL } },
        { &hf_globex_mdp3_price_precision,
            { "Price Precision",
              "globex.mdp3.priceprecision",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x0,
              "Specifies price decimal precision for EBS instrument",
              HFILL } },
        { &hf_globex_mdp3_price_quote_currency,
            { "Price Quote Currency",
              "globex.mdp3.pricequotecurrency",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Local (counter) currency",
              HFILL } },
        { &hf_globex_mdp3_price_quote_method,
            { "Price Quote Method",
              "globex.mdp3.pricequotemethod",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Price quotation method",
              HFILL } },
        { &hf_globex_mdp3_price_ratio,
            { "Price Ratio",
              "globex.mdp3.priceratio",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Used for price calculation in spread and leg pricing",
              HFILL } },
        { &hf_globex_mdp3_price_ratio_v19,
            { "Price Ratio",
              "globex.mdp3.priceratio",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_7_64_nullable),
              0x0,
              "Used for price calculation in spread and leg pricing",
              HFILL } },
        { &hf_globex_mdp3_price_ratio_ex,
            { "Price Ratio Ex",
              "globex.mdp3.priceratioex",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Used for price calculation in spread and leg pricing",
              HFILL } },
        { &hf_globex_mdp3_put_or_call,
            { "Put Or Call",
              "globex.mdp3.putorcall",
              FT_UINT8,
              BASE_DEC,
              VALS(globex_mdp3_put_or_call_vals),
              0x0,
              "Indicates whether an option instrument is a put or call",
              HFILL } },
        { &hf_globex_mdp3_quote_req_id,
            { "Quote Req Id",
              "globex.mdp3.quotereqid",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Quote Request ID defined by the exchange",
              HFILL } },
        { &hf_globex_mdp3_quote_type,
            { "Quote Type",
              "globex.mdp3.quotetype",
              FT_INT8,
              BASE_DEC,
              NULL,
              0x0,
              "Type of quote requested",
              HFILL } },
        { &hf_globex_mdp3_rate_source,
            { "Rate Source",
              "globex.mdp3.ratesource",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Fixing Rate Source",
              HFILL } },
        { &hf_globex_mdp3_reason,
            { "Reason",
              "globex.mdp3.reason",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Reject reason details",
              HFILL } },
        { &hf_globex_mdp3_reference_id,
            { "Reference Id",
              "globex.mdp3.referenceid",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_255),
              0x0,
              "Reference to corresponding Price and Security ID, sequence of MD entry in the message",
              HFILL } },
        { &hf_globex_mdp3_related_instrument_guid,
            { "Related Instrument Guid",
              "globex.mdp3.relatedinstrumentguid",
              FT_UINT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint64_18446744073709551615),
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_related_security_id,
            { "Related Security Id",
              "globex.mdp3.relatedsecurityid",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_related_symbol,
            { "Related Symbol",
              "globex.mdp3.relatedsymbol",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Related instrument Symbol",
              HFILL } },
        { &hf_globex_mdp3_repo_sub_type,
            { "Repo Sub Type",
              "globex.mdp3.reposubtype",
              FT_UINT8,
              BASE_DEC,
              VALS(globex_mdp3_repo_sub_type_vals),
              0x0,
              "Repo Sub Security Type",
              HFILL } },
        { &hf_globex_mdp3_request_timestamp,
            { "Request Timestamp",
              "globex.mdp3.requesttimestamp",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Time of request, recommended to use timestamp as number of nanoseconds since Unix epoch",
              HFILL } },
        { &hf_globex_mdp3_risk_set,
            { "Risk Set",
              "globex.mdp3.riskset",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Risk Set identifies the list of instruments sharing credit limits set up",
              HFILL } },
        { &hf_globex_mdp3_rpt_seq,
            { "Rpt Seq",
              "globex.mdp3.rptseq",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Sequence number of the last Market Data entry processed for the instrument",
              HFILL } },
        { &hf_globex_mdp3_schema_id,
            { "Schema Id",
              "globex.mdp3.schemaid",
              FT_UINT16,
              BASE_DEC,
              VALS(globex_mdp3_schema_id_vals),
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_secret_key_secure_id_expiration,
            { "Secret Key Secure Id Expiration",
              "globex.mdp3.secretkeysecureidexpiration",
              FT_UINT16,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_65535),
              0x0,
              "This indicates in how many days the HMAC secret key will expire",
              HFILL } },
        { &hf_globex_mdp3_security_alt_id,
            { "Security Alt Id",
              "globex.mdp3.securityaltid",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Expanded instrument description. Will contain either ISIN or CUSIP",
              HFILL } },
        { &hf_globex_mdp3_security_alt_id_source,
            { "Security Alt Id Source",
              "globex.mdp3.securityaltidsource",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_security_alt_id_source),
              0x0,
              "Identifies class or source of the SecurityAltID (455) value",
              HFILL } },
        { &hf_globex_mdp3_security_exchange,
            { "Security Exchange",
              "globex.mdp3.securityexchange",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Exchange used to identify a security",
              HFILL } },
        { &hf_globex_mdp3_security_group,
            { "Security Group",
              "globex.mdp3.securitygroup",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_security_id,
            { "Security Id",
              "globex.mdp3.securityid",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_security_id_optional,
            { "Security Id Optional",
              "globex.mdp3.securityidoptional",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_2147483647),
              0x0,
              "If this tag is present, 35=f message is sent for the instrument",
              HFILL } },
        { &hf_globex_mdp3_security_sub_type,
            { "Security Sub Type",
              "globex.mdp3.securitysubtype",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Strategy type",
              HFILL } },
        { &hf_globex_mdp3_security_trading_event,
            { "Security Trading Event",
              "globex.mdp3.securitytradingevent",
              FT_UINT8,
              BASE_DEC,
              VALS(globex_mdp3_security_trading_event_vals),
              0x0,
              "Identifies an additional event or a rule related to the status",
              HFILL } },
        { &hf_globex_mdp3_security_trading_status,
            { "Security Trading Status",
              "globex.mdp3.securitytradingstatus",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_security_trading_status),
              0x0,
              "Identifies the trading status applicable to the instrument or Security Group",
              HFILL } },
        { &hf_globex_mdp3_security_type,
            { "Security Type",
              "globex.mdp3.securitytype",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_security_update_action,
            { "Security Update Action",
              "globex.mdp3.securityupdateaction",
              FT_CHAR,
              BASE_HEX,
              VALS(globex_mdp3_security_update_action_vals),
              0x0,
              "Last Security update action on Incremental feed, 'D' or 'M' is used when a mid-week deletion or modification (i.e. extension) occurs",
              HFILL } },
        { &hf_globex_mdp3_sending_time,
            { "Sending Time",
              "globex.mdp3.sendingtime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Packet Sending Time",
              HFILL } },
        { &hf_globex_mdp3_session,
            { "Session",
              "globex.mdp3.session",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Session ID",
              HFILL } },
        { &hf_globex_mdp3_session_text,
            { "Session Text",
              "globex.mdp3.sessiontext",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Reject reason details",
              HFILL } },
        { &hf_globex_mdp3_settl_currency,
            { "Settl Currency",
              "globex.mdp3.settlcurrency",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Identifies currency used for settlement, if different from trading currency",
              HFILL } },
        { &hf_globex_mdp3_settl_date,
            { "Settl Date",
              "globex.mdp3.settldate",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Settle (Value) Date corresponding to Trade Date",
              HFILL } },
        { &hf_globex_mdp3_settl_type,
            { "Settl Type",
              "globex.mdp3.settltype",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "For SPOTs will contain 0. For Fixed date NDFs will contain the value 'B'. For the standard NDFs tenors expressed using Dx, Mx, Wx, and Yx values, where 'x' does not denote business days, but calendar days",
              HFILL } },
        { &hf_globex_mdp3_settlement_locale,
            { "Settlement Locale",
              "globex.mdp3.settlementlocale",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Settlement Locale. Optionally used to differentiate settlement location",
              HFILL } },
        { &hf_globex_mdp3_side,
            { "Side",
              "globex.mdp3.side",
              FT_UINT8,
              BASE_DEC,
              VALS(globex_mdp3_side_vals),
              0x0,
              "Side of order",
              HFILL } },
        { &hf_globex_mdp3_side_v19,
            { "Side",
              "globex.mdp3.side",
              FT_INT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_127),
              0x0,
              "Side requested",
              HFILL } },
        { &hf_globex_mdp3_side_optional,
            { "Side Optional",
              "globex.mdp3.sideoptional",
              FT_INT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_127),
              0x0,
              "Side requested",
              HFILL } },
        { &hf_globex_mdp3_start_date,
            { "Start Date",
              "globex.mdp3.startdate",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Start date of a financing deal, i.e. the date the buyer pays the seller cash and takes control of the collateral",
              HFILL } },
        { &hf_globex_mdp3_strike_currency,
            { "Strike Currency",
              "globex.mdp3.strikecurrency",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Currency in which the StrikePrice is denominated",
              HFILL } },
        { &hf_globex_mdp3_strike_price,
            { "Strike Price",
              "globex.mdp3.strikeprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Strike Price for an option instrument",
              HFILL } },
        { &hf_globex_mdp3_strike_price_v19,
            { "Strike Price",
              "globex.mdp3.strikeprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_7_64_nullable),
              0x0,
              "Strike Price for an option instrument",
              HFILL } },
        { &hf_globex_mdp3_strike_price_ex,
            { "Strike Price Ex",
              "globex.mdp3.strikepriceex",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Strike Price for an option instrument",
              HFILL } },
        { &hf_globex_mdp3_sub_fraction,
            { "Sub Fraction",
              "globex.mdp3.subfraction",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_255),
              0x0,
              "Price Denominator of Sub Fraction",
              HFILL } },
        { &hf_globex_mdp3_subscription_req_type,
            { "Subscription Req Type",
              "globex.mdp3.subscriptionreqtype",
              FT_UINT8,
              BASE_DEC,
              VALS(globex_mdp3_subscription_req_type_vals),
              0x0,
              "Subscription Request Type indicates to the type of response expected",
              HFILL } },
        { &hf_globex_mdp3_symbol,
            { "Symbol",
              "globex.mdp3.symbol",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Instrument Name or Symbol",
              HFILL } },
        { &hf_globex_mdp3_tcp_sending_time,
            { "Tcp Sending Time",
              "globex.mdp3.tcpsendingtime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Packet Sending Time, nanoseconds since the Unix epoch",
              HFILL } },
        { &hf_globex_mdp3_template_id,
            { "Template Id",
              "globex.mdp3.templateid",
              FT_UINT16,
              BASE_DEC,
              VALS(globex_mdp3_template_id_vals),
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_term_code,
            { "Term Code",
              "globex.mdp3.termcode",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Full Repo Term Code",
              HFILL } },
        { &hf_globex_mdp3_termination_type,
            { "Termination Type",
              "globex.mdp3.terminationtype",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "For Repos the timing or method for terminating the agreement. Term code",
              HFILL } },
        { &hf_globex_mdp3_text,
            { "Text",
              "globex.mdp3.text",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Free format text string. May include logout confirmation or reason for logout",
              HFILL } },
        { &hf_globex_mdp3_tick_rule,
            { "Tick Rule",
              "globex.mdp3.tickrule",
              FT_INT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_127),
              0x0,
              "VTT code referencing variable tick table",
              HFILL } },
        { &hf_globex_mdp3_tot_num_reports,
            { "Tot Num Reports",
              "globex.mdp3.totnumreports",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Total number of messages replayed in the loop",
              HFILL } },
        { &hf_globex_mdp3_tot_num_reports_optional,
            { "Tot Num Reports Optional",
              "globex.mdp3.totnumreportsoptional",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_4294967295),
              0x0,
              "Total number of instruments in the Replay loop. Used on Replay Feed only",
              HFILL } },
        { &hf_globex_mdp3_trade_date,
            { "Trade Date",
              "globex.mdp3.tradedate",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Trade Session Date",
              HFILL } },
        { &hf_globex_mdp3_trade_id,
            { "Trade Id",
              "globex.mdp3.tradeid",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "Unique Trade ID per instrument and Trading Date",
              HFILL } },
        { &hf_globex_mdp3_trade_link_id,
            { "Trade Link Id",
              "globex.mdp3.tradelinkid",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Contains the workup ID; unique per instrument per day",
              HFILL } },
        { &hf_globex_mdp3_tradeable_size,
            { "Tradeable Size",
              "globex.mdp3.tradeablesize",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_2147483647),
              0x0,
              "Tradeable qty",
              HFILL } },
        { &hf_globex_mdp3_trading_reference_date,
            { "Trading Reference Date",
              "globex.mdp3.tradingreferencedate",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Indicates session date corresponding to the settlement price in tag 1150-TradingReferencePrice",
              HFILL } },
        { &hf_globex_mdp3_trading_reference_price,
            { "Trading Reference Price",
              "globex.mdp3.tradingreferenceprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Reference price for prelisted instruments or the last calculated Settlement whether it be Theoretical, Preliminary or a Final Settle of the session.",
              HFILL } },
        { &hf_globex_mdp3_trading_reference_price_v19,
            { "Trading Reference Price",
              "globex.mdp3.tradingreferenceprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_7_64_nullable),
              0x0,
              "Reference price for prelisted instruments or the last calculated Settlement whether it be Theoretical, Preliminary or a Final Settle of the session.",
              HFILL } },
        { &hf_globex_mdp3_trading_reference_price_ex,
            { "Trading Reference Price Ex",
              "globex.mdp3.tradingreferencepriceex",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "Reference price for prelisted instruments or the last calculated Settlement whether it be Theoretical, Preliminary or a Final Settle of the session.",
              HFILL } },
        { &hf_globex_mdp3_transact_time,
            { "Transact Time",
              "globex.mdp3.transacttime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Start of event processing time in number of nanoseconds since Unix epoch",
              HFILL } },
        { &hf_globex_mdp3_underlying_country_of_issue,
            { "Underlying Country Of Issue",
              "globex.mdp3.underlyingcountryofissue",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Underlying Security's CountryOfIssue. See CountryOfIssue (470) field for description",
              HFILL } },
        { &hf_globex_mdp3_underlying_financial_instrument_full_name,
            { "Underlying Financial Instrument Full Name",
              "globex.mdp3.underlyingfinancialinstrumentfullname",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Long Name of the Underlying Instrument. For the instruments listed on Globex this value will be the same as of that contained in Security Definition Tag 2714-FinancialInstrumentFullName",
              HFILL } },
        { &hf_globex_mdp3_underlying_instrument_guid,
            { "Underlying Instrument Guid",
              "globex.mdp3.underlyinginstrumentguid",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "Underlying Instrument GUID. Collateral security identifier in REF Data API services",
              HFILL } },
        { &hf_globex_mdp3_underlying_instrument_guid_optional,
            { "Underlying Instrument Guid Optional",
              "globex.mdp3.underlyinginstrumentguidoptional",
              FT_UINT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint64_18446744073709551615),
              0x0,
              "Underlying GUID. For Repo specials populated with individual instrument GUID of the underlying security",
              HFILL } },
        { &hf_globex_mdp3_underlying_issuer,
            { "Underlying Issuer",
              "globex.mdp3.underlyingissuer",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Underlying Security's Issuer. See Tag 106-Issuer field for description",
              HFILL } },
        { &hf_globex_mdp3_underlying_maturity_date,
            { "Underlying Maturity Date",
              "globex.mdp3.underlyingmaturitydate",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Underlying Security's Maturity Date. Will be populated with Maturity Date of the underlying security instrument for Repo Specials only",
              HFILL } },
        { &hf_globex_mdp3_underlying_max_life_time,
            { "Underlying Max Life Time",
              "globex.mdp3.underlyingmaxlifetime",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_255),
              0x0,
              "Max life time of the underlying instruments qualifying for the GC basket in number of year. Will contain null value for Repo specials",
              HFILL } },
        { &hf_globex_mdp3_underlying_min_days_to_maturity,
            { "Underlying Min Days To Maturity",
              "globex.mdp3.underlyingmindaystomaturity",
              FT_UINT16,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_65535),
              0x0,
              "Minimum days to maturity remaining of the underlying instruments to qualify for GC basket. Will contain null value for Repo specials",
              HFILL } },
        { &hf_globex_mdp3_underlying_product,
            { "Underlying Product",
              "globex.mdp3.underlyingproduct",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x0,
              "Product complex",
              HFILL } },
        { &hf_globex_mdp3_underlying_product_optional,
            { "Underlying Product Optional",
              "globex.mdp3.underlyingproductoptional",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_255),
              0x0,
              "Product complex",
              HFILL } },
        { &hf_globex_mdp3_underlying_security_alt_id,
            { "Underlying Security Alt Id",
              "globex.mdp3.underlyingsecurityaltid",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Underlying Alternate Security identifier value as qualified by Tag 305-UnderlyingSecuityAltIDSource (e.g. CUSIP, ISIN, etc). For Repo special will contain underlying CUSIP or ISIN. For GC Repo may contain a synthetic CUSIP or ISIN representing a basket",
              HFILL } },
        { &hf_globex_mdp3_underlying_security_alt_id_source,
            { "Underlying Security Alt Id Source",
              "globex.mdp3.underlyingsecurityaltidsource",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_underlying_security_alt_id_source),
              0x0,
              "Identifies class or source of the UnderlyingSecurityAltID (458) value",
              HFILL } },
        { &hf_globex_mdp3_underlying_security_id,
            { "Underlying Security Id",
              "globex.mdp3.underlyingsecurityid",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "Unique Instrument ID as qualified by the exchange per tag 305-UnderlyingSecurityIDSource",
              HFILL } },
        { &hf_globex_mdp3_underlying_security_id_optional,
            { "Underlying Security Id Optional",
              "globex.mdp3.underlyingsecurityidoptional",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_int32_2147483647),
              0x0,
              "Underlying Security ID as qualified by tag 305-UnderlyingSecurityIDSource. Provided only if the underlying is a Globex listed instrument, this value will be the same as that contained in Security Definition Tag 48-SecurityID.",
              HFILL } },
        { &hf_globex_mdp3_underlying_security_type,
            { "Underlying Security Type",
              "globex.mdp3.underlyingsecuritytype",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_underlying_symbol,
            { "Underlying Symbol",
              "globex.mdp3.underlyingsymbol",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Underlying Instrument Symbol (Contract Name)",
              HFILL } },
        { &hf_globex_mdp3_unit_of_measure,
            { "Unit Of Measure",
              "globex.mdp3.unitofmeasure",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Unit of measure for the products' original contract size. This will be populated for all products listed on CME Globex",
              HFILL } },
        { &hf_globex_mdp3_unit_of_measure_qty,
            { "Unit Of Measure Qty",
              "globex.mdp3.unitofmeasureqty",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "This field contains the contract size for each instrument. Used in combination with tag 996-UnitofMeasure",
              HFILL } },
        { &hf_globex_mdp3_unit_of_measure_qty_v19,
            { "Unit Of Measure Qty",
              "globex.mdp3.unitofmeasureqty",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_7_64_nullable),
              0x0,
              "This field contains the contract size for each instrument. Used in combination with tag 996-UnitofMeasure",
              HFILL } },
        { &hf_globex_mdp3_unit_of_measure_qty_ex,
            { "Unit Of Measure Qty Ex",
              "globex.mdp3.unitofmeasureqtyex",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_decimal_9_64_nullable),
              0x0,
              "This field contains the contract size for each instrument. Used in combination with tag 996-UnitofMeasure",
              HFILL } },
        { &hf_globex_mdp3_user_defined_instrument,
            { "User Defined Instrument",
              "globex.mdp3.userdefinedinstrument",
              FT_CHAR,
              BASE_HEX,
              NULL,
              0x0,
              "User-defined instruments flag",
              HFILL } },
        { &hf_globex_mdp3_uuid,
            { "Uuid",
              "globex.mdp3.uuid",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "Session Identifier defined as type long uInt64, recommended to use timestamp as number of microseconds since Unix epoch",
              HFILL } },
        { &hf_globex_mdp3_version,
            { "Version",
              "globex.mdp3.version",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_week,
            { "Week",
              "globex.mdp3.week",
              FT_UINT8,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_255),
              0x0,
              "WW",
              HFILL } },
        { &hf_globex_mdp3_workup_trading_status,
            { "Workup Trading Status",
              "globex.mdp3.workuptradingstatus",
              FT_UINT8,
              BASE_DEC,
              VALS(globex_mdp3_workup_trading_status_vals),
              0x0,
              "Identifies the trading status applicable to the instrument",
              HFILL } },
        { &hf_globex_mdp3_year,
            { "Year",
              "globex.mdp3.year",
              FT_UINT16,
              BASE_CUSTOM,
              CF_FUNC(globex_mdp3_format_nullable_uint32_65535),
              0x0,
              "YYYY",
              HFILL } },

        /* Bit Fields */
        { &hf_globex_mdp3_actual,
            { "Actual",
              "globex.mdp3.actual",
              FT_BOOLEAN,
              8,
              NULL,
              0x02,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_block_trade_eligible,
            { "Block Trade Eligible",
              "globex.mdp3.blocktradeeligible",
              FT_BOOLEAN,
              32,
              NULL,
              0x04,
              "BlockTradeEligible",
              HFILL } },
        { &hf_globex_mdp3_daily_product_eligibility,
            { "Daily Product Eligibility",
              "globex.mdp3.dailyproducteligibility",
              FT_BOOLEAN,
              32,
              NULL,
              0x20000,
              "DailyProductEligibility",
              HFILL } },
        { &hf_globex_mdp3_decaying_product_eligibility,
            { "Decaying Product Eligibility",
              "globex.mdp3.decayingproducteligibility",
              FT_BOOLEAN,
              32,
              NULL,
              0x8000,
              "DecayingProductEligibility",
              HFILL } },
        { &hf_globex_mdp3_ebf_eligible,
            { "Ebf Eligible",
              "globex.mdp3.ebfeligible",
              FT_BOOLEAN,
              32,
              NULL,
              0x10,
              "EBFEligible",
              HFILL } },
        { &hf_globex_mdp3_efix_instrument,
            { "Efix Instrument",
              "globex.mdp3.efixinstrument",
              FT_BOOLEAN,
              32,
              NULL,
              0x4000000,
              "eFIXInstrument",
              HFILL } },
        { &hf_globex_mdp3_efp_eligible,
            { "Efp Eligible",
              "globex.mdp3.efpeligible",
              FT_BOOLEAN,
              32,
              NULL,
              0x08,
              "EFPEligible",
              HFILL } },
        { &hf_globex_mdp3_efr_eligible,
            { "Efr Eligible",
              "globex.mdp3.efreligible",
              FT_BOOLEAN,
              32,
              NULL,
              0x40,
              "EFREligible",
              HFILL } },
        { &hf_globex_mdp3_efs_eligible,
            { "Efs Eligible",
              "globex.mdp3.efseligible",
              FT_BOOLEAN,
              32,
              NULL,
              0x20,
              "EFSEligible",
              HFILL } },
        { &hf_globex_mdp3_electronic_match_eligible,
            { "Electronic Match Eligible",
              "globex.mdp3.electronicmatcheligible",
              FT_BOOLEAN,
              32,
              NULL,
              0x01,
              "ElectronicMatchEligible",
              HFILL } },
        { &hf_globex_mdp3_end_of_event,
            { "End Of Event",
              "globex.mdp3.endofevent",
              FT_BOOLEAN,
              8,
              NULL,
              0x80,
              "EndOfEvent",
              HFILL } },
        { &hf_globex_mdp3_final,
            { "Final",
              "globex.mdp3.final",
              FT_BOOLEAN,
              8,
              NULL,
              0x01,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_final_daily,
            { "Final Daily",
              "globex.mdp3.finaldaily",
              FT_BOOLEAN,
              8,
              NULL,
              0x01,
              "FinalDaily",
              HFILL } },
        { &hf_globex_mdp3_gt_orders_eligibility,
            { "Gt Orders Eligibility",
              "globex.mdp3.gtorderseligibility",
              FT_BOOLEAN,
              32,
              NULL,
              0x40000,
              "GTOrdersEligibility",
              HFILL } },
        { &hf_globex_mdp3_hedge_instrument,
            { "Hedge Instrument",
              "globex.mdp3.hedgeinstrument",
              FT_BOOLEAN,
              32,
              NULL,
              0x8000000,
              "HedgeInstrument",
              HFILL } },
        { &hf_globex_mdp3_ilink_indicative_mass_quoting_eligible,
            { "ILink Indicative Mass Quoting Eligible",
              "globex.mdp3.ilinkindicativemassquotingeligible",
              FT_BOOLEAN,
              32,
              NULL,
              0x100,
              "iLinkIndicativeMassQuotingEligible",
              HFILL } },
        { &hf_globex_mdp3_implied_matching_eligibility,
            { "Implied Matching Eligibility",
              "globex.mdp3.impliedmatchingeligibility",
              FT_BOOLEAN,
              32,
              NULL,
              0x80000,
              "ImpliedMatchingEligibility",
              HFILL } },
        { &hf_globex_mdp3_intraday,
            { "Intraday",
              "globex.mdp3.intraday",
              FT_BOOLEAN,
              8,
              NULL,
              0x08,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_inverted_book,
            { "Inverted Book",
              "globex.mdp3.invertedbook",
              FT_BOOLEAN,
              32,
              NULL,
              0x400000,
              "InvertedBook",
              HFILL } },
        { &hf_globex_mdp3_is_aon_instrument,
            { "Is Aon Instrument",
              "globex.mdp3.isaoninstrument",
              FT_BOOLEAN,
              32,
              NULL,
              0x800000,
              "IsAoNInstrument",
              HFILL } },
        { &hf_globex_mdp3_is_fractional,
            { "Is Fractional",
              "globex.mdp3.isfractional",
              FT_BOOLEAN,
              32,
              NULL,
              0x800,
              "IsFractional",
              HFILL } },
        { &hf_globex_mdp3_last_implied_msg,
            { "Last Implied Msg",
              "globex.mdp3.lastimpliedmsg",
              FT_BOOLEAN,
              8,
              NULL,
              0x10,
              "LastImpliedMsg",
              HFILL } },
        { &hf_globex_mdp3_last_quote_msg,
            { "Last Quote Msg",
              "globex.mdp3.lastquotemsg",
              FT_BOOLEAN,
              8,
              NULL,
              0x04,
              "LastQuoteMsg",
              HFILL } },
        { &hf_globex_mdp3_last_stats_msg,
            { "Last Stats Msg",
              "globex.mdp3.laststatsmsg",
              FT_BOOLEAN,
              8,
              NULL,
              0x08,
              "LastStatsMsg",
              HFILL } },
        { &hf_globex_mdp3_last_trade_msg,
            { "Last Trade Msg",
              "globex.mdp3.lasttrademsg",
              FT_BOOLEAN,
              8,
              NULL,
              0x01,
              "LastTradeMsg",
              HFILL } },
        { &hf_globex_mdp3_last_volume_msg,
            { "Last Volume Msg",
              "globex.mdp3.lastvolumemsg",
              FT_BOOLEAN,
              8,
              NULL,
              0x02,
              "LastVolumeMsg",
              HFILL } },
        { &hf_globex_mdp3_mtf_regulated,
            { "Mtf Regulated",
              "globex.mdp3.mtfregulated",
              FT_BOOLEAN,
              32,
              NULL,
              0x2000000,
              "MTFRegulated",
              HFILL } },
        { &hf_globex_mdp3_negative_price_outright_eligible,
            { "Negative Price Outright Eligible",
              "globex.mdp3.negativepriceoutrighteligible",
              FT_BOOLEAN,
              32,
              NULL,
              0x400,
              "NegativePriceOutrightEligible",
              HFILL } },
        { &hf_globex_mdp3_negative_strike_eligible,
            { "Negative Strike Eligible",
              "globex.mdp3.negativestrikeeligible",
              FT_BOOLEAN,
              32,
              NULL,
              0x200,
              "NegativeStrikeEligible",
              HFILL } },
        { &hf_globex_mdp3_null_value,
            { "Null Value",
              "globex.mdp3.nullvalue",
              FT_BOOLEAN,
              8,
              NULL,
              0x80,
              "NullValue",
              HFILL } },
        { &hf_globex_mdp3_order_cross_eligible,
            { "Order Cross Eligible",
              "globex.mdp3.ordercrosseligible",
              FT_BOOLEAN,
              32,
              NULL,
              0x02,
              "OrderCrossEligible",
              HFILL } },
        { &hf_globex_mdp3_otc_eligible,
            { "Otc Eligible",
              "globex.mdp3.otceligible",
              FT_BOOLEAN,
              32,
              NULL,
              0x80,
              "OTCEligible",
              HFILL } },
        { &hf_globex_mdp3_recovery_msg,
            { "Recovery Msg",
              "globex.mdp3.recoverymsg",
              FT_BOOLEAN,
              8,
              NULL,
              0x20,
              "RecoveryMsg",
              HFILL } },
        { &hf_globex_mdp3_reserved_21_to_32,
            { "Reserved 21 To 32",
              "globex.mdp3.reserved21to32",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0xFFF00000,
              "12 reserved bits",
              HFILL } },
        { &hf_globex_mdp3_reserved_23_to_32,
            { "Reserved 23 To 32",
              "globex.mdp3.reserved23to32",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0xFFC00000,
              "10 reserved bits",
              HFILL } },
        { &hf_globex_mdp3_reserved_25_to_32,
            { "Reserved 25 To 32",
              "globex.mdp3.reserved25to32",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0xFF000000,
              "8 reserved bits",
              HFILL } },
        { &hf_globex_mdp3_reserved_29_to_32,
            { "Reserved 29 To 32",
              "globex.mdp3.reserved29to32",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0xF0000000,
              "4 reserved bits",
              HFILL } },
        { &hf_globex_mdp3_reserved_5_to_7,
            { "Reserved 5 To 7",
              "globex.mdp3.reserved5to7",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x70,
              "3 reserved bits",
              HFILL } },
        { &hf_globex_mdp3_reserved_7,
            { "Reserved 7",
              "globex.mdp3.reserved7",
              FT_BOOLEAN,
              8,
              NULL,
              0x40,
              "1 reserved bit",
              HFILL } },
        { &hf_globex_mdp3_rfq_cross_eligible,
            { "Rfq Cross Eligible",
              "globex.mdp3.rfqcrosseligible",
              FT_BOOLEAN,
              32,
              NULL,
              0x2000,
              "RFQCrossEligible",
              HFILL } },
        { &hf_globex_mdp3_rounded,
            { "Rounded",
              "globex.mdp3.rounded",
              FT_BOOLEAN,
              8,
              NULL,
              0x04,
              NULL,
              HFILL } },
        { &hf_globex_mdp3_sef_regulated,
            { "Sef Regulated",
              "globex.mdp3.sefregulated",
              FT_BOOLEAN,
              32,
              NULL,
              0x1000000,
              "SEFRegulated",
              HFILL } },
        { &hf_globex_mdp3_triangulation_eligible,
            { "Triangulation Eligible",
              "globex.mdp3.triangulationeligible",
              FT_BOOLEAN,
              32,
              NULL,
              0x100000,
              "TriangulationEligible",
              HFILL } },
        { &hf_globex_mdp3_variable_cab_eligible,
            { "Variable Cab Eligible",
              "globex.mdp3.variablecabeligible",
              FT_BOOLEAN,
              32,
              NULL,
              0x200000,
              "VariableCabEligible",
              HFILL } },
        { &hf_globex_mdp3_variable_product_eligibility,
            { "Variable Product Eligibility",
              "globex.mdp3.variableproducteligibility",
              FT_BOOLEAN,
              32,
              NULL,
              0x10000,
              "VariableProductEligibility",
              HFILL } },
        { &hf_globex_mdp3_volatility_quoted_option,
            { "Volatility Quoted Option",
              "globex.mdp3.volatilityquotedoption",
              FT_BOOLEAN,
              32,
              NULL,
              0x1000,
              "VolatilityQuotedOption",
              HFILL } },
        { &hf_globex_mdp3_zero_price_outright_eligible,
            { "Zero Price Outright Eligible",
              "globex.mdp3.zeropriceoutrighteligible",
              FT_BOOLEAN,
              32,
              NULL,
              0x4000,
              "ZeroPriceOutrightEligible",
              HFILL } },

        /* Bitfields */
        { &hf_globex_mdp3_match_event_indicator,
            { "Match Event Indicator",
              "globex.mdp3.matcheventindicator",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              "MatchEventIndicator bit set",
              HFILL } },
        { &hf_globex_mdp3_settl_price_type,
            { "Settl Price Type",
              "globex.mdp3.settlpricetype",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              "SettlPriceType bit set",
              HFILL } },
        { &hf_globex_mdp3_inst_attrib_value,
            { "Inst Attrib Value",
              "globex.mdp3.instattribvalue",
              FT_UINT32,
              BASE_HEX,
              NULL,
              0x0,
              "InstAttribValue bit set",
              HFILL } },
        { &hf_globex_mdp3_inst_attrib_value_v111,
            { "Inst Attrib Value",
              "globex.mdp3.instattribvalue",
              FT_UINT32,
              BASE_HEX,
              NULL,
              0x0,
              "InstAttribValue bit set",
              HFILL } },
        { &hf_globex_mdp3_inst_attrib_value_v19,
            { "Inst Attrib Value",
              "globex.mdp3.instattribvalue",
              FT_UINT32,
              BASE_HEX,
              NULL,
              0x0,
              "InstAttribValue bit set",
              HFILL } },
        { &hf_globex_mdp3_settl_price_type_v18,
            { "Settl Price Type",
              "globex.mdp3.settlpricetype",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              "SettlPriceType bit set",
              HFILL } },
        { &hf_globex_mdp3_inst_attrib_value_v18,
            { "Inst Attrib Value",
              "globex.mdp3.instattribvalue",
              FT_UINT32,
              BASE_HEX,
              NULL,
              0x0,
              "InstAttribValue bit set",
              HFILL } },
    };

    static int *ett[] = {
        &ett_globex_mdp3,
        &ett_globex_mdp3_header,
        &ett_globex_mdp3_message,
        &ett_globex_mdp3_match_event_indicator,
        &ett_globex_mdp3_settl_price_type,
        &ett_globex_mdp3_inst_attrib_value,
        &ett_globex_mdp3_inst_attrib_value_v111,
        &ett_globex_mdp3_inst_attrib_value_v19,
        &ett_globex_mdp3_settl_price_type_v18,
        &ett_globex_mdp3_inst_attrib_value_v18,
        &ett_globex_mdp3_message_header,
        &ett_globex_mdp3_simple_binary_header,
        &ett_globex_mdp3_channel_reset_groups,
        &ett_globex_mdp3_group_size,
        &ett_globex_mdp3_channel_reset_group,
        &ett_globex_mdp3_incremental_refresh_volume_groups,
        &ett_globex_mdp3_incremental_refresh_volume_group,
        &ett_globex_mdp3_related_sym_groups,
        &ett_globex_mdp3_related_sym_group,
        &ett_globex_mdp3_incremental_refresh_book_groups,
        &ett_globex_mdp3_incremental_refresh_book_group,
        &ett_globex_mdp3_incremental_refresh_book_order_id_groups,
        &ett_globex_mdp3_group_size_8_byte,
        &ett_globex_mdp3_incremental_refresh_book_order_id_group,
        &ett_globex_mdp3_incremental_refresh_order_book_groups,
        &ett_globex_mdp3_incremental_refresh_order_book_group,
        &ett_globex_mdp3_incremental_refresh_trade_summary_groups,
        &ett_globex_mdp3_incremental_refresh_trade_summary_group,
        &ett_globex_mdp3_incremental_refresh_trade_summary_order_id_groups,
        &ett_globex_mdp3_incremental_refresh_trade_summary_order_id_group,
        &ett_globex_mdp3_incremental_refresh_daily_statistics_groups,
        &ett_globex_mdp3_incremental_refresh_daily_statistics_group,
        &ett_globex_mdp3_incremental_refresh_limits_banding_groups,
        &ett_globex_mdp3_incremental_refresh_limits_banding_group,
        &ett_globex_mdp3_incremental_refresh_session_statistics_groups,
        &ett_globex_mdp3_incremental_refresh_session_statistics_group,
        &ett_globex_mdp3_snapshot_full_refresh_groups,
        &ett_globex_mdp3_snapshot_full_refresh_group,
        &ett_globex_mdp3_snapshot_full_refresh_order_book_groups,
        &ett_globex_mdp3_snapshot_full_refresh_order_book_group,
        &ett_globex_mdp3_maturity_month_year,
        &ett_globex_mdp3_events_groups,
        &ett_globex_mdp3_events_group,
        &ett_globex_mdp3_feed_types_groups,
        &ett_globex_mdp3_feed_types_group,
        &ett_globex_mdp3_inst_attrib_groups,
        &ett_globex_mdp3_inst_attrib_group,
        &ett_globex_mdp3_lot_type_rules_groups,
        &ett_globex_mdp3_lot_type_rules_group,
        &ett_globex_mdp3_option_underlyings_groups,
        &ett_globex_mdp3_option_underlyings_group,
        &ett_globex_mdp3_option_related_instruments_groups,
        &ett_globex_mdp3_option_related_instruments_group,
        &ett_globex_mdp3_legs_groups,
        &ett_globex_mdp3_legs_group,
        &ett_globex_mdp3_repo_underlyings_groups,
        &ett_globex_mdp3_repo_underlyings_group,
        &ett_globex_mdp3_repo_related_instruments_groups,
        &ett_globex_mdp3_repo_related_instruments_group,
        &ett_globex_mdp3_broken_dates_groups,
        &ett_globex_mdp3_broken_dates_group,
        &ett_globex_mdp3_snapshot_refresh_top_orders_groups,
        &ett_globex_mdp3_snapshot_refresh_top_orders_group,
        &ett_globex_mdp3_security_status_workup_groups,
        &ett_globex_mdp3_security_status_workup_group,
        &ett_globex_mdp3_snapshot_full_refresh_tcp_groups,
        &ett_globex_mdp3_snapshot_full_refresh_tcp_group,
        &ett_globex_mdp3_collateral_market_value_groups,
        &ett_globex_mdp3_collateral_market_value_group,
        &ett_globex_mdp3_fx_lot_type_rules_groups,
        &ett_globex_mdp3_fx_lot_type_rules_group,
        &ett_globex_mdp3_trading_sessions_groups,
        &ett_globex_mdp3_trading_sessions_group,
        &ett_globex_mdp3_incremental_refresh_book_long_groups,
        &ett_globex_mdp3_incremental_refresh_book_long_group,
        &ett_globex_mdp3_incremental_refresh_book_long_order_id_groups,
        &ett_globex_mdp3_incremental_refresh_book_long_order_id_group,
        &ett_globex_mdp3_incremental_refresh_trade_summary_long_groups,
        &ett_globex_mdp3_incremental_refresh_trade_summary_long_group,
        &ett_globex_mdp3_incremental_refresh_trade_summary_long_order_id_groups,
        &ett_globex_mdp3_incremental_refresh_trade_summary_long_order_id_group,
        &ett_globex_mdp3_incremental_refresh_volume_long_groups,
        &ett_globex_mdp3_incremental_refresh_volume_long_group,
        &ett_globex_mdp3_incremental_refresh_session_statistics_long_groups,
        &ett_globex_mdp3_incremental_refresh_session_statistics_long_group,
        &ett_globex_mdp3_snapshotfull_refresh_tcp_long_groups,
        &ett_globex_mdp3_snapshotfull_refresh_tcp_long_group,
        &ett_globex_mdp3_snapshot_full_refresh_long_groups,
        &ett_globex_mdp3_snapshot_full_refresh_long_group,
        &ett_globex_mdp3_market_data_request_security_groups,
        &ett_globex_mdp3_market_data_request_security_group,
        &ett_globex_mdp3_market_data_request_related_symbol_groups,
        &ett_globex_mdp3_market_data_request_related_symbol_group,
        &ett_globex_mdp3_request_ack_security_groups,
        &ett_globex_mdp3_request_ack_security_group,
        &ett_globex_mdp3_request_ack_related_symbol_groups,
        &ett_globex_mdp3_request_ack_related_symbol_group,
        &ett_globex_mdp3_security_list_request_security_groups,
        &ett_globex_mdp3_security_list_request_security_group,
        &ett_globex_mdp3_security_list_request_related_symbol_groups,
        &ett_globex_mdp3_security_list_request_related_symbol_group,
        &ett_globex_mdp3_security_status_request_security_groups,
        &ett_globex_mdp3_security_status_request_security_group,
        &ett_globex_mdp3_security_status_request_related_symbol_groups,
        &ett_globex_mdp3_security_status_request_related_symbol_group,
        &ett_globex_mdp3_client_technical_header,
        &ett_globex_mdp3_server_technical_header,
        &ett_globex_mdp3_incremental_refresh_trade_summary_groups_v111,
        &ett_globex_mdp3_incremental_refresh_trade_summary_group_v111,
        &ett_globex_mdp3_inst_attrib_groups_v111,
        &ett_globex_mdp3_inst_attrib_group_v111,
        &ett_globex_mdp3_repo_underlyings_groups_v110,
        &ett_globex_mdp3_repo_underlyings_group_v110,
        &ett_globex_mdp3_inst_attrib_groups_v19,
        &ett_globex_mdp3_inst_attrib_group_v19,
        &ett_globex_mdp3_legacy_legs_groups,
        &ett_globex_mdp3_legacy_legs_group,
        &ett_globex_mdp3_incremental_refresh_book_legacy_groups,
        &ett_globex_mdp3_incremental_refresh_book_legacy_group,
        &ett_globex_mdp3_incremental_refresh_book_order_id_groups_v19,
        &ett_globex_mdp3_incremental_refresh_book_order_id_group_v19,
        &ett_globex_mdp3_incremental_refresh_daily_statistics_legacy_groups,
        &ett_globex_mdp3_incremental_refresh_daily_statistics_legacy_group,
        &ett_globex_mdp3_incremental_refresh_limits_banding_legacy_groups,
        &ett_globex_mdp3_incremental_refresh_limits_banding_legacy_group,
        &ett_globex_mdp3_incremental_refresh_session_statistics_legacy_groups,
        &ett_globex_mdp3_incremental_refresh_session_statistics_legacy_group,
        &ett_globex_mdp3_snapshot_full_refresh_legacy_groups,
        &ett_globex_mdp3_snapshot_full_refresh_legacy_group,
        &ett_globex_mdp3_related_sym_groups_v19,
        &ett_globex_mdp3_related_sym_group_v19,
        &ett_globex_mdp3_incremental_refresh_trade_summary_legacy_groups,
        &ett_globex_mdp3_incremental_refresh_trade_summary_legacy_group,
        &ett_globex_mdp3_incremental_refresh_order_book_legacy_groups,
        &ett_globex_mdp3_incremental_refresh_order_book_legacy_group,
        &ett_globex_mdp3_snapshot_full_refresh_order_book_legacy_groups,
        &ett_globex_mdp3_snapshot_full_refresh_order_book_legacy_group,
        &ett_globex_mdp3_incremental_refresh_book_groups_v19,
        &ett_globex_mdp3_incremental_refresh_book_group_v19,
        &ett_globex_mdp3_incremental_refresh_order_book_groups_v19,
        &ett_globex_mdp3_incremental_refresh_order_book_group_v19,
        &ett_globex_mdp3_incremental_refresh_limits_banding_groups_v19,
        &ett_globex_mdp3_incremental_refresh_limits_banding_group_v19,
        &ett_globex_mdp3_snapshot_full_refresh_order_book_groups_v19,
        &ett_globex_mdp3_snapshot_full_refresh_order_book_group_v19,
        &ett_globex_mdp3_legs_groups_v19,
        &ett_globex_mdp3_legs_group_v19,
        &ett_globex_mdp3_inst_attrib_groups_v18,
        &ett_globex_mdp3_inst_attrib_group_v18,
        &ett_globex_mdp3_incremental_refresh_book_groups_v18,
        &ett_globex_mdp3_incremental_refresh_book_group_v18,
        &ett_globex_mdp3_incremental_refresh_daily_statistics_groups_v18,
        &ett_globex_mdp3_incremental_refresh_daily_statistics_group_v18,
        &ett_globex_mdp3_incremental_refresh_limits_banding_groups_v18,
        &ett_globex_mdp3_incremental_refresh_limits_banding_group_v18,
        &ett_globex_mdp3_incremental_refresh_session_statistics_groups_v18,
        &ett_globex_mdp3_incremental_refresh_session_statistics_group_v18,
        &ett_globex_mdp3_incremental_refresh_trade_groups,
        &ett_globex_mdp3_incremental_refresh_trade_group,
        &ett_globex_mdp3_incremental_refresh_volume_groups_v18,
        &ett_globex_mdp3_incremental_refresh_volume_group_v18,
        &ett_globex_mdp3_snapshot_full_refresh_groups_v18,
        &ett_globex_mdp3_snapshot_full_refresh_group_v18,
        &ett_globex_mdp3_incremental_refresh_trade_summary_groups_v18,
        &ett_globex_mdp3_incremental_refresh_trade_summary_group_v18,
        &ett_globex_mdp3_incremental_refresh_order_book_groups_v18,
        &ett_globex_mdp3_incremental_refresh_order_book_group_v18,
        &ett_globex_mdp3_snapshot_full_refresh_order_book_groups_v18,
        &ett_globex_mdp3_snapshot_full_refresh_order_book_group_v18,
        &ett_globex_mdp3_incremental_refresh_session_statistics_groups_v16,
        &ett_globex_mdp3_incremental_refresh_session_statistics_group_v16,
        &ett_globex_mdp3_incremental_refresh_trade_summary_groups_v16,
        &ett_globex_mdp3_incremental_refresh_trade_summary_group_v16,
    };

    static ei_register_info ei[] = {
        { &ei_globex_mdp3_length,
            { "globex.mdp3.length.invalid",
              PI_MALFORMED,
              PI_ERROR,
              "Message length does not account for the parsed fields",
              EXPFILL } },
    };

    proto_globex_mdp3 = proto_register_protocol("Cme Mdp3", "GLOBEX/MDP3", "globex.mdp3");

    proto_register_field_array(proto_globex_mdp3, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    expert_module_t *expert_globex_mdp3 = expert_register_protocol(proto_globex_mdp3);
    expert_register_field_array(expert_globex_mdp3, ei, array_length(ei));

    module_t *preferences = prefs_register_protocol(proto_globex_mdp3, NULL);

    prefs_register_enum_preference(
        preferences,
        "version",
        "Protocol version",
        "Version used when dissecting, Automatic selects by the packet send time",
        &globex_mdp3_pref_version,
        globex_mdp3_pref_version_vals,
        false);

    prefs_register_bool_preference(
        preferences,
        "show.headers",
        "Show Headers",
        "Show Headers in the protocol tree",
        &globex_mdp3_show_headers);

    prefs_register_bool_preference(
        preferences,
        "show.schemamessages",
        "Show Schema Messages",
        "Show Schema Messages in the protocol tree",
        &globex_mdp3_show_schema_messages);

    prefs_register_bool_preference(
        preferences,
        "show.applicationmessages",
        "Show Application Messages",
        "Show Application Messages in the protocol tree",
        &globex_mdp3_show_application_messages);

    prefs_register_bool_preference(
        preferences,
        "show.structs",
        "Show Structs",
        "Show Structs in the protocol tree",
        &globex_mdp3_show_structs);

    prefs_register_bool_preference(
        preferences,
        "show.padding",
        "Show Padding",
        "Show padding bytes in the protocol tree",
        &globex_mdp3_show_padding);

    prefs_register_uint_preference(
        preferences,
        "decimal.places",
        "Decimal places",
        "Decimal places shown for scaled fields, the default is the full wire precision",
        10,
        &globex_mdp3_pref_decimal_places);

    prefs_register_enum_preference(
        preferences,
        "role.assume",
        "Assume role",
        "Connection role assumed for every frame, for captures that start mid conversation",
        &globex_mdp3_pref_assume_role,
        globex_mdp3_assume_role_vals,
        false);

    prefs_register_uint_preference(
        preferences,
        "role.acceptorport",
        "Acceptor port",
        "Port the acceptor listens on, 0 resolves each frame's role from its conversation",
        10,
        &globex_mdp3_pref_acceptor_port);

    prefs_register_bool_preference(
        preferences,
        "role.swapsides",
        "Swap sides",
        "The first frame seen of each conversation was the acceptor's, not the initiator's, for captures that start mid conversation",
        &globex_mdp3_pref_swap_sides);

    prefs_register_bool_preference(
        preferences,
        "show.indexes",
        "Show Indexes",
        "Number the entries of a repeating group in the protocol tree",
        &globex_mdp3_pref_show_indexes);

    range_convert_str(
        wmem_epan_scope(),
        &globex_mdp3_pref_ports,
        GLOBEX_MDP3_PORTS_PREFERENCE_DEFAULT,
        GLOBEX_MDP3_PORTS_PREFERENCE_MAXIMUM);
    prefs_register_range_preference(
        preferences,
        "ports",
        "Ports",
        "Ports this feed arrives on, set to the ports the exchange assigned this deployment",
        &globex_mdp3_pref_ports,
        GLOBEX_MDP3_PORTS_PREFERENCE_MAXIMUM);

    globex_mdp3_handle = register_dissector("globex.mdp3", dissect_globex_mdp3, proto_globex_mdp3);
}

void
proto_reg_handoff_globex_mdp3(void)
{
    heur_dissector_add("udp", dissect_globex_mdp3_udp_heur, "Cme Mdp3 over UDP",
        "globex_mdp3_udp", proto_globex_mdp3, HEURISTIC_ENABLE);
    heur_dissector_add("tcp", dissect_globex_mdp3_tcp_heur, "Cme Mdp3 over TCP",
        "globex_mdp3_tcp", proto_globex_mdp3, HEURISTIC_ENABLE);

    dissector_add_for_decode_as("udp.port", globex_mdp3_handle);
    dissector_add_for_decode_as("tcp.port", globex_mdp3_handle);
}
