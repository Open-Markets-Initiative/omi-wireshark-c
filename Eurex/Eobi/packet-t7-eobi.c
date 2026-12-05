// packet-t7-eobi.c
/* packet-t7-eobi.c
 * Routines for Eurex T7 Eobi dissection
 *
 * Aggregated protocol versions: 15.0, 14.1, 14.0, 13.1, 13.0, 12.1, 12.0, 11.1, 11.0, 10.1, 10.0, 9.1, 9.0, 8.1, 8.0, 7.1, 7.0, 6.1, 6.0, 5.0, 4.0, 3.0, 2.5
 * Version selection: automatic by send time, or forced by preference
 *
 * Generated from the Omi binary model library
 *
 * Models:
 *   Eurex.T7.Eobi.Fbe.v15.0
 *   Eurex.T7.Eobi.Fbe.v14.1
 *   Eurex.T7.Eobi.Fbe.v14.0
 *   Eurex.T7.Eobi.Fbe.v13.1
 *   Eurex.T7.Eobi.Fbe.v13.0
 *   Eurex.T7.Eobi.Fbe.v12.1
 *   Eurex.T7.Eobi.Fbe.v12.0
 *   Eurex.T7.Eobi.Fbe.v11.1
 *   Eurex.T7.Eobi.Fbe.v11.0
 *   Eurex.T7.Eobi.Fbe.v10.1
 *   Eurex.T7.Eobi.Fbe.v10.0
 *   Eurex.T7.Eobi.Fbe.v9.1
 *   Eurex.T7.Eobi.Fbe.v9.0
 *   Eurex.T7.Eobi.Fbe.v8.1
 *   Eurex.T7.Eobi.Fbe.v8.0
 *   Eurex.T7.Eobi.Fbe.v7.1
 *   Eurex.T7.Eobi.Fbe.v7.0
 *   Eurex.T7.Eobi.Fbe.v6.1
 *   Eurex.T7.Eobi.Fbe.v6.0
 *   Eurex.T7.Eobi.Fbe.v5.0
 *   Eurex.T7.Eobi.Fbe.v4.0
 *   Eurex.T7.Eobi.Fbe.v3.0
 *   Eurex.T7.Eobi.Fbe.v2.5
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

#include <config.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/prefs.h>
#include <wsutil/array.h>

void proto_register_t7_eobi(void);
void proto_reg_handoff_t7_eobi(void);

static dissector_handle_t t7_eobi_handle;

static int proto_t7_eobi;

/*
 * T7 Eobi Protocol
 */

#define T7_EOBI_PROTOCOL_NAME "Eurex T7 Eobi"
#define T7_EOBI_PROTOCOL_SHORT "T7.EOBI"
#define T7_EOBI_PROTOCOL_FILTER "t7.eobi"

/*
 * T7 Eobi Header
 */

#define T7_EOBI_HEADER_SIZE 32 /* Packet Header */

/*
 * T7 Eobi Field Handles
 */

static int hf_t7_eobi_aggressor_side;
static int hf_t7_eobi_aggressor_time;
static int hf_t7_eobi_aggressor_timestamp;
static int hf_t7_eobi_algorithmic_trade_indicator;
static int hf_t7_eobi_appl_seq_num;
static int hf_t7_eobi_appl_seq_reset_indicator;
static int hf_t7_eobi_bid_ord_type;
static int hf_t7_eobi_bid_px;
static int hf_t7_eobi_bid_size;
static int hf_t7_eobi_bid_size_v61;
static int hf_t7_eobi_body_len;
static int hf_t7_eobi_completion_indicator;
static int hf_t7_eobi_contract_date;
static int hf_t7_eobi_cross_request_type;
static int hf_t7_eobi_dscp;
static int hf_t7_eobi_display_qty;
static int hf_t7_eobi_display_qty_v61;
static int hf_t7_eobi_exec_id;
static int hf_t7_eobi_exercise_style;
static int hf_t7_eobi_fast_market_indicator;
static int hf_t7_eobi_hhi_indicator;
static int hf_t7_eobi_high_px;
static int hf_t7_eobi_imbalance_qty;
static int hf_t7_eobi_imbalance_qty_v61;
static int hf_t7_eobi_implied_market_indicator;
static int hf_t7_eobi_input_source;
static int hf_t7_eobi_instrument_scope_product_complex;
static int hf_t7_eobi_last_fragment;
static int hf_t7_eobi_last_msg_seq_num_processed;
static int hf_t7_eobi_last_px;
static int hf_t7_eobi_last_qty;
static int hf_t7_eobi_last_qty_v61;
static int hf_t7_eobi_last_update_time;
static int hf_t7_eobi_leg_price;
static int hf_t7_eobi_leg_ratio_multiplier;
static int hf_t7_eobi_leg_ratio_qty;
static int hf_t7_eobi_leg_security_id;
static int hf_t7_eobi_leg_security_type;
static int hf_t7_eobi_leg_side;
static int hf_t7_eobi_leg_symbol;
static int hf_t7_eobi_low_px;
static int hf_t7_eobi_market_condition;
static int hf_t7_eobi_market_segment_id;
static int hf_t7_eobi_mass_market_condition;
static int hf_t7_eobi_mass_sold_out_indicator;
static int hf_t7_eobi_match_sub_type;
static int hf_t7_eobi_match_type;
static int hf_t7_eobi_maturity_date;
static int hf_t7_eobi_md_entry_px;
static int hf_t7_eobi_md_entry_size;
static int hf_t7_eobi_md_entry_size_v61;
static int hf_t7_eobi_md_entry_type;
static int hf_t7_eobi_md_origin_type;
static int hf_t7_eobi_msg_seq_num;
static int hf_t7_eobi_multi_leg_price_model;
static int hf_t7_eobi_multi_leg_reporting_type;
static int hf_t7_eobi_no_legs;
static int hf_t7_eobi_no_md_entries;
static int hf_t7_eobi_no_related_sym;
static int hf_t7_eobi_non_disclosed_trade_volume;
static int hf_t7_eobi_number_of_buy_orders;
static int hf_t7_eobi_number_of_buy_sides;
static int hf_t7_eobi_number_of_sell_orders;
static int hf_t7_eobi_number_of_sell_sides;
static int hf_t7_eobi_offer_ord_type;
static int hf_t7_eobi_offer_px;
static int hf_t7_eobi_offer_size;
static int hf_t7_eobi_offer_size_v61;
static int hf_t7_eobi_opt_attribute;
static int hf_t7_eobi_ord_type;
static int hf_t7_eobi_pad1;
static int hf_t7_eobi_pad2;
static int hf_t7_eobi_pad3;
static int hf_t7_eobi_pad4;
static int hf_t7_eobi_pad5;
static int hf_t7_eobi_pad6;
static int hf_t7_eobi_pad7;
static int hf_t7_eobi_partition_id;
static int hf_t7_eobi_potential_security_trading_event;
static int hf_t7_eobi_prev_display_qty;
static int hf_t7_eobi_prev_display_qty_v61;
static int hf_t7_eobi_prev_price;
static int hf_t7_eobi_prev_price_hhi_indicator;
static int hf_t7_eobi_price;
static int hf_t7_eobi_product_complex;
static int hf_t7_eobi_put_or_call;
static int hf_t7_eobi_quantity_scaling_factor;
static int hf_t7_eobi_related_price;
static int hf_t7_eobi_related_price_type;
static int hf_t7_eobi_related_security_id;
static int hf_t7_eobi_request_time;
static int hf_t7_eobi_resting_cxl_qty;
static int hf_t7_eobi_resting_cxl_qty_v61;
static int hf_t7_eobi_resting_hidden_qty;
static int hf_t7_eobi_resting_hidden_qty_v70;
static int hf_t7_eobi_resting_hidden_qty_v61;
static int hf_t7_eobi_security_desc;
static int hf_t7_eobi_security_id;
static int hf_t7_eobi_security_mass_status;
static int hf_t7_eobi_security_mass_trading_event;
static int hf_t7_eobi_security_mass_trading_status;
static int hf_t7_eobi_security_reference_data_supplement;
static int hf_t7_eobi_security_status;
static int hf_t7_eobi_security_sub_type;
static int hf_t7_eobi_security_trading_event;
static int hf_t7_eobi_security_trading_status;
static int hf_t7_eobi_security_type;
static int hf_t7_eobi_settl_method;
static int hf_t7_eobi_side;
static int hf_t7_eobi_sold_out_indicator;
static int hf_t7_eobi_strike_price;
static int hf_t7_eobi_template_id;
static int hf_t7_eobi_tes_security_mass_status;
static int hf_t7_eobi_tes_security_status;
static int hf_t7_eobi_tes_trad_ses_status;
static int hf_t7_eobi_tot_no_orders;
static int hf_t7_eobi_trad_ses_status;
static int hf_t7_eobi_trade_condition;
static int hf_t7_eobi_trade_condition_v80;
static int hf_t7_eobi_trading_hhi_indicator;
static int hf_t7_eobi_trading_session_id;
static int hf_t7_eobi_trading_session_sub_id;
static int hf_t7_eobi_trading_style;
static int hf_t7_eobi_trans_bkd_time;
static int hf_t7_eobi_transact_time;
static int hf_t7_eobi_trd_match_id;
static int hf_t7_eobi_trd_reg_ts_execution_time;
static int hf_t7_eobi_trd_reg_ts_prev_time_priority;
static int hf_t7_eobi_trd_reg_ts_time_in;
static int hf_t7_eobi_trd_reg_ts_time_priority;
static int hf_t7_eobi_trd_type;

/*
 * T7 Eobi Subtrees
 */

static int ett_t7_eobi;
static int ett_t7_eobi_header;
static int ett_t7_eobi_message;
static int ett_t7_eobi_message_header_comp;
static int ett_t7_eobi_instrmt_leg_grp_comp;
static int ett_t7_eobi_related_instrument_grp_comp;
static int ett_t7_eobi_remaining_order_details_comp;
static int ett_t7_eobi_md_instrument_entry_grp_comp;
static int ett_t7_eobi_sec_mass_stat_grp_comp;
static int ett_t7_eobi_order_details_comp;
static int ett_t7_eobi_md_trade_entry_grp_comp;
static int ett_t7_eobi_md_instrument_entry_grp_comp_v131;
static int ett_t7_eobi_md_trade_entry_grp_comp_v131;
static int ett_t7_eobi_instrmt_leg_grp_comp_v130;
static int ett_t7_eobi_md_instrument_entry_grp_comp_v101;
static int ett_t7_eobi_sec_mass_stat_grp_comp_v101;
static int ett_t7_eobi_order_details_comp_v101;
static int ett_t7_eobi_sec_mass_stat_grp_comp_v91;
static int ett_t7_eobi_md_instrument_entry_grp_comp_v80;
static int ett_t7_eobi_instrmt_leg_grp_comp_v70;
static int ett_t7_eobi_md_instrument_entry_grp_comp_v61;
static int ett_t7_eobi_order_details_comp_v61;
static int ett_t7_eobi_md_trade_entry_grp_comp_v61;
static int ett_t7_eobi_md_instrument_entry_grp_comp_v50;
static int ett_t7_eobi_md_trade_entry_grp_comp_v50;
static int ett_t7_eobi_order_details_comp_v30;
static int ett_t7_eobi_eobi_header;

/*
 * T7 Eobi Expert Information
 */

/* Message length does not account for the parsed fields */
#define T7_EOBI_LENGTH_EXPERT_FILTER "t7.eobi.length.invalid"
#define T7_EOBI_LENGTH_EXPERT_GROUP PI_MALFORMED
#define T7_EOBI_LENGTH_EXPERT_SEVERITY PI_ERROR
#define T7_EOBI_LENGTH_EXPERT_SUMMARY "Message length does not account for the parsed fields"

static expert_field ei_t7_eobi_length;

/*
 * T7 Eobi Preferences
 */

#define T7_EOBI_VERSION_PREFERENCE_NAME "version"
#define T7_EOBI_VERSION_PREFERENCE_TITLE "Protocol version"
#define T7_EOBI_VERSION_PREFERENCE_DESCRIPTION "Version used when dissecting, Automatic selects by the packet send time"

#define T7_EOBI_VERSION_AUTOMATIC 0
#define T7_EOBI_VERSION_15_0     1
#define T7_EOBI_VERSION_14_1     2
#define T7_EOBI_VERSION_14_0     3
#define T7_EOBI_VERSION_13_1     4
#define T7_EOBI_VERSION_13_0     5
#define T7_EOBI_VERSION_12_1     6
#define T7_EOBI_VERSION_12_0     7
#define T7_EOBI_VERSION_11_1     8
#define T7_EOBI_VERSION_11_0     9
#define T7_EOBI_VERSION_10_1     10
#define T7_EOBI_VERSION_10_0     11
#define T7_EOBI_VERSION_9_1     12
#define T7_EOBI_VERSION_9_0     13
#define T7_EOBI_VERSION_8_1     14
#define T7_EOBI_VERSION_8_0     15
#define T7_EOBI_VERSION_7_1     16
#define T7_EOBI_VERSION_7_0     17
#define T7_EOBI_VERSION_6_1     18
#define T7_EOBI_VERSION_6_0     19
#define T7_EOBI_VERSION_5_0     20
#define T7_EOBI_VERSION_4_0     21
#define T7_EOBI_VERSION_3_0     22
#define T7_EOBI_VERSION_2_5     23

static const enum_val_t t7_eobi_pref_version_vals[] = {
    { "automatic", "Automatic (by send time)", T7_EOBI_VERSION_AUTOMATIC },
    { "v15.0", "15.0", T7_EOBI_VERSION_15_0 },
    { "v14.1", "14.1", T7_EOBI_VERSION_14_1 },
    { "v14.0", "14.0", T7_EOBI_VERSION_14_0 },
    { "v13.1", "13.1", T7_EOBI_VERSION_13_1 },
    { "v13.0", "13.0", T7_EOBI_VERSION_13_0 },
    { "v12.1", "12.1", T7_EOBI_VERSION_12_1 },
    { "v12.0", "12.0", T7_EOBI_VERSION_12_0 },
    { "v11.1", "11.1", T7_EOBI_VERSION_11_1 },
    { "v11.0", "11.0", T7_EOBI_VERSION_11_0 },
    { "v10.1", "10.1", T7_EOBI_VERSION_10_1 },
    { "v10.0", "10.0", T7_EOBI_VERSION_10_0 },
    { "v9.1", "9.1", T7_EOBI_VERSION_9_1 },
    { "v9.0", "9.0", T7_EOBI_VERSION_9_0 },
    { "v8.1", "8.1", T7_EOBI_VERSION_8_1 },
    { "v8.0", "8.0", T7_EOBI_VERSION_8_0 },
    { "v7.1", "7.1", T7_EOBI_VERSION_7_1 },
    { "v7.0", "7.0", T7_EOBI_VERSION_7_0 },
    { "v6.1", "6.1", T7_EOBI_VERSION_6_1 },
    { "v6.0", "6.0", T7_EOBI_VERSION_6_0 },
    { "v5.0", "5.0", T7_EOBI_VERSION_5_0 },
    { "v4.0", "4.0", T7_EOBI_VERSION_4_0 },
    { "v3.0", "3.0", T7_EOBI_VERSION_3_0 },
    { "v2.5", "2.5", T7_EOBI_VERSION_2_5 },
    { NULL, NULL, 0 }
};

/* The version a frame was read with, for the protocol line */
static const char *
t7_eobi_version_name(int version)
{
    switch (version) {
    case T7_EOBI_VERSION_15_0:
        return "15.0";
    case T7_EOBI_VERSION_14_1:
        return "14.1";
    case T7_EOBI_VERSION_14_0:
        return "14.0";
    case T7_EOBI_VERSION_13_1:
        return "13.1";
    case T7_EOBI_VERSION_13_0:
        return "13.0";
    case T7_EOBI_VERSION_12_1:
        return "12.1";
    case T7_EOBI_VERSION_12_0:
        return "12.0";
    case T7_EOBI_VERSION_11_1:
        return "11.1";
    case T7_EOBI_VERSION_11_0:
        return "11.0";
    case T7_EOBI_VERSION_10_1:
        return "10.1";
    case T7_EOBI_VERSION_10_0:
        return "10.0";
    case T7_EOBI_VERSION_9_1:
        return "9.1";
    case T7_EOBI_VERSION_9_0:
        return "9.0";
    case T7_EOBI_VERSION_8_1:
        return "8.1";
    case T7_EOBI_VERSION_8_0:
        return "8.0";
    case T7_EOBI_VERSION_7_1:
        return "7.1";
    case T7_EOBI_VERSION_7_0:
        return "7.0";
    case T7_EOBI_VERSION_6_1:
        return "6.1";
    case T7_EOBI_VERSION_6_0:
        return "6.0";
    case T7_EOBI_VERSION_5_0:
        return "5.0";
    case T7_EOBI_VERSION_4_0:
        return "4.0";
    case T7_EOBI_VERSION_3_0:
        return "3.0";
    case T7_EOBI_VERSION_2_5:
        return "2.5";
    }

    return "";
}

static int t7_eobi_pref_version = T7_EOBI_VERSION_AUTOMATIC;

/* Version effective times, seconds since the unix epoch */
#define T7_EOBI_EFFECTIVE_15_0 UINT64_C(1794182400) /* 2026-11-09 */
#define T7_EOBI_EFFECTIVE_14_1 UINT64_C(1779062400) /* 2026-05-18 */
#define T7_EOBI_EFFECTIVE_14_0 UINT64_C(1762732800) /* 2025-11-10 */
#define T7_EOBI_EFFECTIVE_13_1 UINT64_C(1747612800) /* 2025-05-19 */
#define T7_EOBI_EFFECTIVE_13_0 UINT64_C(1731888000) /* 2024-11-18 */
#define T7_EOBI_EFFECTIVE_12_1 UINT64_C(1715558400) /* 2024-05-13 */
#define T7_EOBI_EFFECTIVE_12_0 UINT64_C(1700438400) /* 2023-11-20 */
#define T7_EOBI_EFFECTIVE_11_1 UINT64_C(1684713600) /* 2023-05-22 */
#define T7_EOBI_EFFECTIVE_11_0 UINT64_C(1668988800) /* 2022-11-21 */
#define T7_EOBI_EFFECTIVE_10_1 UINT64_C(1656288000) /* 2022-06-27 */
#define T7_EOBI_EFFECTIVE_10_0 UINT64_C(1637539200) /* 2021-11-22 */
#define T7_EOBI_EFFECTIVE_9_1 UINT64_C(1624838400) /* 2021-06-28 */
#define T7_EOBI_EFFECTIVE_9_0 UINT64_C(1606089600) /* 2020-11-23 */
#define T7_EOBI_EFFECTIVE_8_1 UINT64_C(1593388800) /* 2020-06-29 */
#define T7_EOBI_EFFECTIVE_8_0 UINT64_C(1574035200) /* 2019-11-18 */
#define T7_EOBI_EFFECTIVE_7_1 UINT64_C(1558915200) /* 2019-05-27 */
#define T7_EOBI_EFFECTIVE_7_0 UINT64_C(1543795200) /* 2018-12-03 */
#define T7_EOBI_EFFECTIVE_6_1 UINT64_C(1529280000) /* 2018-06-18 */
#define T7_EOBI_EFFECTIVE_6_0 UINT64_C(1512345600) /* 2017-12-04 */
#define T7_EOBI_EFFECTIVE_5_0 UINT64_C(1497830400) /* 2017-06-19 */
#define T7_EOBI_EFFECTIVE_4_0 UINT64_C(1479686400) /* 2016-11-21 */
#define T7_EOBI_EFFECTIVE_3_0 UINT64_C(1448236800) /* 2015-11-23 */

/* Environments the feed is published in, the destination endpoint names a frame's */
#define T7_EOBI_ENVIRONMENT_AUTOMATIC 0
#define T7_EOBI_ENVIRONMENT_PRODUCTION 1
#define T7_EOBI_ENVIRONMENT_CERTIFICATION 2

#define T7_EOBI_ENVIRONMENT_PREFERENCE_NAME "environment"
#define T7_EOBI_ENVIRONMENT_PREFERENCE_TITLE "Environment"
#define T7_EOBI_ENVIRONMENT_PREFERENCE_DESCRIPTION "Environment the capture was taken in, Automatic resolves it from the destination endpoint"

static const enum_val_t t7_eobi_environment_vals[] = {
    { "automatic", "Automatic (by destination)", T7_EOBI_ENVIRONMENT_AUTOMATIC },
    { "production", "Production", T7_EOBI_ENVIRONMENT_PRODUCTION },
    { "certification", "Certification", T7_EOBI_ENVIRONMENT_CERTIFICATION },
    { NULL, NULL, 0 }
};

static int t7_eobi_pref_environment = T7_EOBI_ENVIRONMENT_AUTOMATIC;

/* Show preferences, one per message and struct */
#define T7_EOBI_SHOW_STRUCTS_PREFERENCE_NAME "show.structs"
#define T7_EOBI_SHOW_STRUCTS_PREFERENCE_TITLE "Show Structs"
#define T7_EOBI_SHOW_STRUCTS_PREFERENCE_DESCRIPTION "Show Structs in the protocol tree"

#define T7_EOBI_SHOW_APPLICATION_MESSAGES_PREFERENCE_NAME "show.applicationmessages"
#define T7_EOBI_SHOW_APPLICATION_MESSAGES_PREFERENCE_TITLE "Show Application Messages"
#define T7_EOBI_SHOW_APPLICATION_MESSAGES_PREFERENCE_DESCRIPTION "Show Application Messages in the protocol tree"

#define T7_EOBI_SHOW_HEADERS_PREFERENCE_NAME "show.headers"
#define T7_EOBI_SHOW_HEADERS_PREFERENCE_TITLE "Show Headers"
#define T7_EOBI_SHOW_HEADERS_PREFERENCE_DESCRIPTION "Show Headers in the protocol tree"

static bool t7_eobi_show_structs = true;
static bool t7_eobi_show_application_messages = true;
static bool t7_eobi_show_headers = true;

/* Show padding preference */
#define T7_EOBI_SHOW_PADDING_PREFERENCE_NAME "show.padding"
#define T7_EOBI_SHOW_PADDING_PREFERENCE_TITLE "Show Padding"
#define T7_EOBI_SHOW_PADDING_PREFERENCE_DESCRIPTION "Show padding bytes in the protocol tree"

static bool t7_eobi_show_padding = false;

/* Decimal places shown, the wire precision by default */
#define T7_EOBI_DECIMAL_PREFERENCE_NAME "decimal.places"
#define T7_EOBI_DECIMAL_PREFERENCE_TITLE "Decimal places"
#define T7_EOBI_DECIMAL_PREFERENCE_DESCRIPTION "Decimal places shown for scaled fields, the default is the full wire precision"

static unsigned t7_eobi_pref_decimal_places = 8;

/* Entries of a repeating group are numbered */
#define T7_EOBI_INDEXES_PREFERENCE_NAME "show.indexes"
#define T7_EOBI_INDEXES_PREFERENCE_TITLE "Show Indexes"
#define T7_EOBI_INDEXES_PREFERENCE_DESCRIPTION "Number the entries of a repeating group in the protocol tree"

static bool t7_eobi_pref_show_indexes = true;

/*
 * T7 Eobi Methods
 */

/* Select the protocol version, from the preference, the
   schema the frame declares, or the capture clock in seconds
   since the unix epoch against the environment's dates */
static int
t7_eobi_version(uint64_t seconds, int environment _U_)
{
    if (t7_eobi_pref_version != T7_EOBI_VERSION_AUTOMATIC) {
        return t7_eobi_pref_version;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_15_0) {
        return T7_EOBI_VERSION_15_0;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_14_1) {
        return T7_EOBI_VERSION_14_1;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_14_0) {
        return T7_EOBI_VERSION_14_0;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_13_1) {
        return T7_EOBI_VERSION_13_1;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_13_0) {
        return T7_EOBI_VERSION_13_0;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_12_1) {
        return T7_EOBI_VERSION_12_1;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_12_0) {
        return T7_EOBI_VERSION_12_0;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_11_1) {
        return T7_EOBI_VERSION_11_1;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_11_0) {
        return T7_EOBI_VERSION_11_0;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_10_1) {
        return T7_EOBI_VERSION_10_1;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_10_0) {
        return T7_EOBI_VERSION_10_0;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_9_1) {
        return T7_EOBI_VERSION_9_1;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_9_0) {
        return T7_EOBI_VERSION_9_0;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_8_1) {
        return T7_EOBI_VERSION_8_1;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_8_0) {
        return T7_EOBI_VERSION_8_0;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_7_1) {
        return T7_EOBI_VERSION_7_1;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_7_0) {
        return T7_EOBI_VERSION_7_0;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_6_1) {
        return T7_EOBI_VERSION_6_1;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_6_0) {
        return T7_EOBI_VERSION_6_0;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_5_0) {
        return T7_EOBI_VERSION_5_0;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_4_0) {
        return T7_EOBI_VERSION_4_0;
    }

    if (seconds >= T7_EOBI_EFFECTIVE_3_0) {
        return T7_EOBI_VERSION_3_0;
    }

    return T7_EOBI_VERSION_2_5;
}

/* Round the fraction to the preferred decimal places, half away from zero */
static void
t7_eobi_decimal_places(char *buf)
{
    char *point = strchr(buf, '.');

    if (point == NULL) {
        return;
    }

    unsigned places = t7_eobi_pref_decimal_places;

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
t7_eobi_format_decimal_4_64_nullable(char *buf, uint64_t raw)
{
    int64_t value = (int64_t)raw;

    if (value == 0x8000000000000000) {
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

    t7_eobi_decimal_places(buf);
}

/* Format an implied 8 decimal place value */
static void
t7_eobi_format_decimal_8_64_nullable(char *buf, uint64_t raw)
{
    int64_t value = (int64_t)raw;

    if (value == 0x8000000000000000) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }
    int64_t units = value / 100000000;
    int64_t fraction = value % 100000000;

    if (fraction < 0) {
        fraction = -fraction;
    }

    if (value < 0 && units == 0) {
        snprintf(buf, ITEM_LABEL_LENGTH, "-0.%08" PRId64, fraction);
    }
    else {
        snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64 ".%08" PRId64, units, fraction);
    }

    t7_eobi_decimal_places(buf);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
t7_eobi_format_nullable_int32_0x80000000(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0x80000000) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64, value);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
t7_eobi_format_nullable_int64_0x8000000000000000(char *buf, uint64_t raw)
{
    int64_t value = (int64_t)raw;

    if (value == 0x8000000000000000) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64, value);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
t7_eobi_format_nullable_uint32_0xff(char *buf, uint32_t raw)
{
    uint64_t value = (uint32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRIu64, value);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
t7_eobi_format_nullable_uint32_0xffff(char *buf, uint32_t raw)
{
    uint64_t value = (uint32_t)raw;

    if (value == 0xFFFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRIu64, value);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
t7_eobi_format_nullable_uint32_0xffffffff(char *buf, uint32_t raw)
{
    uint64_t value = (uint32_t)raw;

    if (value == 0xFFFFFFFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRIu64, value);
}

/* Broadcast endpoints from the connectivity model */
typedef struct t7_eobi_endpoint {
    uint8_t address[4];
    uint16_t port;
    int environment;
    const char *name;
} t7_eobi_endpoint;

static const t7_eobi_endpoint t7_eobi_endpoints[] = {
    { { 224, 0, 114, 32 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 32 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 33 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 33 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 34 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 34 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 35 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 35 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 36 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 36 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 37 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 37 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 38 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 38 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 39 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 39 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 40 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 40 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 41 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 41 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 42 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 42 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 43 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 43 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 44 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 44 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 45 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 45 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 46 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 46 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 47 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 47 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 48 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 48 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 49 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 49 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 50 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 50 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 51 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 51 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 52 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 52 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 53 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 53 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 54 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 54 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 55 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 55 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 56 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 56 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 57 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 57 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 58 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 58 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 59 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 59 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 60 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 60 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 61 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 61 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 62 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 62 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 63 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 63 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 144 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 144 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 145 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 145 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 146 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 146 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 147 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 147 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 148 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 148 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 149 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 149 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 152 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 152 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 153 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 153 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 154 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 154 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 155 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 155 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 156 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 156 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 157 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 157 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 158 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 158 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 159 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 159 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 128 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 128 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 129 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 129 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 130 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 130 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 131 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 131 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 132 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 132 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 133 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 133 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 134 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 134 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 135 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 135 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 136 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 136 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 137 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 137 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 138 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 138 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 139 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 139 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 140 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 140 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 141 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 141 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 142 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 142 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 143 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 143 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 144 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 144 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 145 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 145 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 146 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 146 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 147 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 147 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 148 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 148 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 149 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 149 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 150 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 150 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 151 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 151 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 152 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 152 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 153 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 153 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 154 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 154 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 155 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 155 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 156 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 156 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 157 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 157 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 158 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 158 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 159 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 159 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 160 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 160 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 161 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 161 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 162 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 162 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 163 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 163 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 164 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 164 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 165 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 165 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 166 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 166 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 167 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 167 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 168 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 168 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 169 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 169 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 170 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 170 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 171 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 171 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 172 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 172 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 173 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 173 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 174 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 174 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 175 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 175 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 176 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 176 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 177 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 177 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 178 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 178 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 179 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 179 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 180 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 180 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 181 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 181 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 182 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 182 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 183 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 183 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 184 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 184 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 185 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 185 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 186 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 186 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 187 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 187 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 188 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 188 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 189 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 189 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 190 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 190 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 191 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 191 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 64 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 64 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 65 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 65 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 66 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 66 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 67 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 67 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 68 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 68 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 69 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 69 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 70 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 70 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 71 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 71 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 72 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 72 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 73 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 73 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 74 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 74 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 75 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 75 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 76 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 76 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 77 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 77 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 78 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 78 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 79 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 79 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 80 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 80 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 81 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 81 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 82 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 82 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 83 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 83 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 84 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 84 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 85 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 85 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 86 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 86 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 87 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 87 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 88 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 88 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 89 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 89 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 90 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 90 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 91 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 91 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 92 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 92 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 93 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 93 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 94 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 94 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 95 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 95 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 160 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 160 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 161 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 161 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 162 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 162 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 163 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 163 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 164 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 164 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 165 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 165 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 168 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 168 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 169 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 169 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 170 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 170 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 171 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 171 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 172 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 172 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 173 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 173 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 174 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 174 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 175 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 175 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 128 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 128 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 129 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 129 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 130 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 130 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 131 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 131 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 132 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 132 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 133 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 133 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 134 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 134 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 135 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 135 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 136 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 136 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 137 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 137 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 138 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 138 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 139 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 139 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 140 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 140 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 141 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 141 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 142 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 142 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 143 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 143 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 144 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 144 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 145 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 145 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 146 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 146 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 147 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 147 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 148 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 148 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 149 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 149 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 150 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 150 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 151 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 151 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 152 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 152 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 153 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 153 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 154 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 154 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 155 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 155 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 156 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 156 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 157 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 157 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 158 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 158 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 159 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 159 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 160 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 160 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 161 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 161 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 162 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 162 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 163 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 163 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 164 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 164 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 165 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 165 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 166 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 166 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 167 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 167 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 168 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 168 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 169 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 169 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 170 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 170 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 171 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 171 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 172 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 172 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 173 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 173 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 174 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 174 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 175 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 175 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 176 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 176 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 177 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 177 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 178 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 178 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 179 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 179 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 180 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 180 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 181 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 181 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 182 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 182 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 183 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 183 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 184 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 184 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 185 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 185 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 186 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 186 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 187 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 187 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 188 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 188 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 189 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 189 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 190 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 190 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 191 }, 59000, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 191 }, 59001, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 32 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 32 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 33 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 33 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 34 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 34 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 35 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 35 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 36 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 36 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 37 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 37 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 38 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 38 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 39 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 39 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 40 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 40 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 41 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 41 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 42 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 42 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 43 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 43 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 44 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 44 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 45 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 45 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 46 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 46 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 47 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 47 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 48 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 48 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 49 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 49 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 50 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 50 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 51 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 51 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 52 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 52 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 53 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 53 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 54 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 54 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 55 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 55 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 56 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 56 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 57 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 57 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 58 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 58 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 59 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 59 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 60 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 60 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 61 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 61 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 62 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 62 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 63 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 63 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 144 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 144 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 145 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 145 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 146 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 146 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 147 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 147 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 148 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 148 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 149 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 149 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 152 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 152 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 153 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 153 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 154 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 154 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 155 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 155 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 156 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 156 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 157 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 157 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 158 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 158 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 159 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 159 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 128 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 128 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 129 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 129 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 130 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 130 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 131 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 131 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 132 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 132 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 133 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 133 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 134 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 134 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 135 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 135 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 136 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 136 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 137 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 137 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 138 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 138 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 139 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 139 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 140 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 140 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 141 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 141 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 142 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 142 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 143 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 143 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 144 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 144 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 145 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 145 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 146 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 146 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 147 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 147 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 148 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 148 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 149 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 149 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 150 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 150 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 151 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 151 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 152 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 152 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 153 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 153 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 154 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 154 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 155 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 155 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 156 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 156 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 157 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 157 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 158 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 158 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 159 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 159 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 160 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 160 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 161 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 161 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 162 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 162 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 163 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 163 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 164 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 164 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 165 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 165 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 166 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 166 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 167 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 167 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 168 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 168 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 169 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 169 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 170 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 170 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 171 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 171 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 172 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 172 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 173 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 173 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 174 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 174 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 175 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 175 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 176 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 176 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 177 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 177 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 178 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 178 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 179 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 179 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 180 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 180 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 181 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 181 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 182 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 182 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 183 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 183 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 184 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 184 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 185 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 185 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 186 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 186 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 187 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 187 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 188 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 188 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 189 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 189 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 190 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 190 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 191 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 29, 191 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed A Eurex Derivatives" },
    { { 224, 0, 114, 64 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 64 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 65 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 65 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 66 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 66 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 67 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 67 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 68 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 68 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 69 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 69 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 70 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 70 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 71 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 71 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 72 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 72 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 73 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 73 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 74 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 74 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 75 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 75 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 76 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 76 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 77 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 77 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 78 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 78 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 79 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 79 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 80 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 80 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 81 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 81 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 82 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 82 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 83 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 83 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 84 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 84 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 85 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 85 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 86 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 86 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 87 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 87 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 88 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 88 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 89 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 89 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 90 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 90 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 91 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 91 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 92 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 92 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 93 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 93 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 94 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 94 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 95 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 95 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 160 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 160 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 161 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 161 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 162 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 162 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 163 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 163 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 164 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 164 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 165 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 165 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 168 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 168 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 169 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 169 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 170 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 170 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 171 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 171 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 172 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 172 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 173 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 173 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 174 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 174 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 175 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 175 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 128 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 128 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 129 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 129 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 130 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 130 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 131 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 131 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 132 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 132 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 133 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 133 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 134 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 134 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 135 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 135 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 136 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 136 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 137 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 137 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 138 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 138 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 139 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 139 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 140 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 140 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 141 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 141 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 142 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 142 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 143 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 143 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 144 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 144 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 145 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 145 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 146 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 146 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 147 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 147 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 148 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 148 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 149 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 149 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 150 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 150 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 151 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 151 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 152 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 152 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 153 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 153 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 154 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 154 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 155 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 155 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 156 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 156 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 157 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 157 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 158 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 158 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 159 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 159 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 160 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 160 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 161 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 161 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 162 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 162 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 163 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 163 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 164 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 164 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 165 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 165 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 166 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 166 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 167 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 167 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 168 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 168 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 169 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 169 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 170 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 170 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 171 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 171 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 172 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 172 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 173 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 173 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 174 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 174 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 175 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 175 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 176 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 176 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 177 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 177 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 178 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 178 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 179 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 179 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 180 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 180 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 181 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 181 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 182 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 182 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 183 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 183 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 184 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 184 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 185 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 185 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 186 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 186 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 187 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 187 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 188 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 188 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 189 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 189 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 190 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 190 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 191 }, 59032, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 30, 191 }, 59033, T7_EOBI_ENVIRONMENT_PRODUCTION, "Feed B Eurex Derivatives" },
    { { 224, 0, 114, 96 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 96 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 97 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 97 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 98 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 98 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 99 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 99 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 100 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 100 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 101 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 101 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 102 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 102 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 103 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 103 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 104 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 104 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 105 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 105 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 106 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 106 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 107 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 107 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 110 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 110 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 111 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 111 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 176 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 176 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 177 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 177 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 178 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 178 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 179 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 179 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 180 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 180 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 181 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 181 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 182 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 182 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 183 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 183 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 184 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 184 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 185 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 185 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 186 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 186 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 187 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 187 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 188 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 188 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 189 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 189 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 190 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 190 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 191 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 191 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 112 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 112 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 113 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 113 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 114 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 114 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 115 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 115 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 116 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 116 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 117 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 117 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 118 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 118 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 119 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 119 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 120 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 120 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 121 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 121 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 122 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 122 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 123 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 123 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 126 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 126 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 127 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 127 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 192 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 192 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 193 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 193 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 194 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 194 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 195 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 195 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 196 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 196 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 197 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 197 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 198 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 198 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 199 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 199 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 200 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 200 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 201 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 201 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 202 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 202 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 203 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 203 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 204 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 204 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 205 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 205 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 206 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 206 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 207 }, 59500, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 207 }, 59501, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 96 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 96 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 97 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 97 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 98 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 98 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 99 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 99 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 100 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 100 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 101 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 101 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 102 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 102 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 103 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 103 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 104 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 104 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 105 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 105 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 106 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 106 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 107 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 107 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 110 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 110 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 111 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 111 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 176 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 176 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 177 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 177 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 178 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 178 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 179 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 179 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 180 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 180 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 181 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 181 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 182 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 182 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 183 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 183 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 184 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 184 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 185 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 185 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 186 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 186 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 187 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 187 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 188 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 188 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 189 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 189 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 190 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 190 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 191 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 191 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed A Eurex Derivatives, Certification" },
    { { 224, 0, 114, 112 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 112 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 113 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 113 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 114 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 114 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 115 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 115 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 116 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 116 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 117 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 117 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 118 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 118 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 119 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 119 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 120 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 120 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 121 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 121 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 122 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 122 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 123 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 123 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 126 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 126 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 127 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 127 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 192 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 192 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 193 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 193 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 194 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 194 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 195 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 195 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 196 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 196 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 197 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 197 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 198 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 198 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 199 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 199 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 200 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 200 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 201 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 201 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 202 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 202 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 203 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 203 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 204 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 204 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 205 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 205 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 206 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 206 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 207 }, 59532, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
    { { 224, 0, 114, 207 }, 59533, T7_EOBI_ENVIRONMENT_CERTIFICATION, "Feed B Eurex Derivatives, Certification" },
};

/* The published endpoint a frame was sent to, NULL for any other destination */
static const t7_eobi_endpoint *
t7_eobi_endpoint_of(packet_info *pinfo)
{
    if (pinfo->net_dst.type != AT_IPv4 || pinfo->net_dst.len != 4) {
        return NULL;
    }

    for (size_t index = 0; index < array_length(t7_eobi_endpoints); index++) {
        const t7_eobi_endpoint *endpoint = &t7_eobi_endpoints[index];

        if (pinfo->destport == endpoint->port && memcmp(pinfo->net_dst.data, endpoint->address, 4) == 0) {
            return endpoint;
        }
    }

    return NULL;
}

/* Environment of a frame, from the preference or the published endpoint
   it was sent to, production for any other destination */
static int
t7_eobi_environment(const t7_eobi_endpoint *endpoint)
{
    if (t7_eobi_pref_environment != T7_EOBI_ENVIRONMENT_AUTOMATIC) {
        return t7_eobi_pref_environment;
    }

    if (endpoint == NULL) {
        return T7_EOBI_ENVIRONMENT_PRODUCTION;
    }

    return endpoint->environment;
}

/*
 * T7 Eobi Fields
 */

/* Aggressor Side */
#define T7_EOBI_AGGRESSOR_SIDE_NAME     "Aggressor Side"
#define T7_EOBI_AGGRESSOR_SIDE_FIX      2446
#define T7_EOBI_AGGRESSOR_SIDE_FILTER   "t7.eobi.aggressorside"
#define T7_EOBI_AGGRESSOR_SIDE_TYPE     FT_UINT8
#define T7_EOBI_AGGRESSOR_SIDE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_AGGRESSOR_SIDE_MASK     0x0
#define T7_EOBI_AGGRESSOR_SIDE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_AGGRESSOR_SIDE_SIZE     1

static const value_string t7_eobi_aggressor_side_vals[] = {
    { 1, "Buy" },
    { 2, "Sell" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_aggressor_side(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_aggressor_side_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_aggressor_side(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_aggressor_side, tvb, offset, T7_EOBI_AGGRESSOR_SIDE_SIZE, T7_EOBI_AGGRESSOR_SIDE_ENCODING);

    return offset + T7_EOBI_AGGRESSOR_SIDE_SIZE;
}

/* Aggressor Time */
#define T7_EOBI_AGGRESSOR_TIME_NAME     "Aggressor Time"
#define T7_EOBI_AGGRESSOR_TIME_FIX      2445
#define T7_EOBI_AGGRESSOR_TIME_FILTER   "t7.eobi.aggressortime"
#define T7_EOBI_AGGRESSOR_TIME_TYPE     FT_ABSOLUTE_TIME
#define T7_EOBI_AGGRESSOR_TIME_DISPLAY  ABSOLUTE_TIME_UTC
#define T7_EOBI_AGGRESSOR_TIME_MASK     0x0
#define T7_EOBI_AGGRESSOR_TIME_ENCODING ENC_TIME_NSECS | ENC_LITTLE_ENDIAN
#define T7_EOBI_AGGRESSOR_TIME_SIZE     8

static unsigned
parse_t7_eobi_aggressor_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if ((int64_t)tvb_get_letoh64(tvb, offset) == 0xFFFFFFFFFFFFFFFF) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_t7_eobi_aggressor_time, tvb, offset, T7_EOBI_AGGRESSOR_TIME_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_t7_eobi_aggressor_time, tvb, offset, T7_EOBI_AGGRESSOR_TIME_SIZE, T7_EOBI_AGGRESSOR_TIME_ENCODING);
    }

    return offset + T7_EOBI_AGGRESSOR_TIME_SIZE;
}

/* Aggressor Timestamp */
#define T7_EOBI_AGGRESSOR_TIMESTAMP_NAME     "Aggressor Timestamp"
#define T7_EOBI_AGGRESSOR_TIMESTAMP_FIX      28820
#define T7_EOBI_AGGRESSOR_TIMESTAMP_FILTER   "t7.eobi.aggressortimestamp"
#define T7_EOBI_AGGRESSOR_TIMESTAMP_TYPE     FT_ABSOLUTE_TIME
#define T7_EOBI_AGGRESSOR_TIMESTAMP_DISPLAY  ABSOLUTE_TIME_UTC
#define T7_EOBI_AGGRESSOR_TIMESTAMP_MASK     0x0
#define T7_EOBI_AGGRESSOR_TIMESTAMP_ENCODING ENC_TIME_NSECS | ENC_LITTLE_ENDIAN
#define T7_EOBI_AGGRESSOR_TIMESTAMP_SIZE     8

static unsigned
parse_t7_eobi_aggressor_timestamp(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if ((int64_t)tvb_get_letoh64(tvb, offset) == 0xFFFFFFFFFFFFFFFF) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_t7_eobi_aggressor_timestamp, tvb, offset, T7_EOBI_AGGRESSOR_TIMESTAMP_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_t7_eobi_aggressor_timestamp, tvb, offset, T7_EOBI_AGGRESSOR_TIMESTAMP_SIZE, T7_EOBI_AGGRESSOR_TIMESTAMP_ENCODING);
    }

    return offset + T7_EOBI_AGGRESSOR_TIMESTAMP_SIZE;
}

/* Algorithmic Trade Indicator */
#define T7_EOBI_ALGORITHMIC_TRADE_INDICATOR_NAME     "Algorithmic Trade Indicator"
#define T7_EOBI_ALGORITHMIC_TRADE_INDICATOR_FIX      2667
#define T7_EOBI_ALGORITHMIC_TRADE_INDICATOR_FILTER   "t7.eobi.algorithmictradeindicator"
#define T7_EOBI_ALGORITHMIC_TRADE_INDICATOR_TYPE     FT_UINT8
#define T7_EOBI_ALGORITHMIC_TRADE_INDICATOR_DISPLAY  BASE_CUSTOM
#define T7_EOBI_ALGORITHMIC_TRADE_INDICATOR_MASK     0x0
#define T7_EOBI_ALGORITHMIC_TRADE_INDICATOR_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_ALGORITHMIC_TRADE_INDICATOR_SIZE     1

static const value_string t7_eobi_algorithmic_trade_indicator_vals[] = {
    { 1, "Algorithmic Trade" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_algorithmic_trade_indicator(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_algorithmic_trade_indicator_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_algorithmic_trade_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_algorithmic_trade_indicator, tvb, offset, T7_EOBI_ALGORITHMIC_TRADE_INDICATOR_SIZE, T7_EOBI_ALGORITHMIC_TRADE_INDICATOR_ENCODING);

    return offset + T7_EOBI_ALGORITHMIC_TRADE_INDICATOR_SIZE;
}

/* Appl Seq Num */
#define T7_EOBI_APPL_SEQ_NUM_NAME        "Appl Seq Num"
#define T7_EOBI_APPL_SEQ_NUM_DESCRIPTION "Application sequence number per Market Segment / Partition"
#define T7_EOBI_APPL_SEQ_NUM_FIX         1181
#define T7_EOBI_APPL_SEQ_NUM_FILTER      "t7.eobi.applseqnum"
#define T7_EOBI_APPL_SEQ_NUM_TYPE        FT_UINT32
#define T7_EOBI_APPL_SEQ_NUM_DISPLAY     BASE_CUSTOM
#define T7_EOBI_APPL_SEQ_NUM_MASK        0x0
#define T7_EOBI_APPL_SEQ_NUM_ENCODING    ENC_LITTLE_ENDIAN
#define T7_EOBI_APPL_SEQ_NUM_SIZE        4

static unsigned
parse_t7_eobi_appl_seq_num(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_appl_seq_num, tvb, offset, T7_EOBI_APPL_SEQ_NUM_SIZE, T7_EOBI_APPL_SEQ_NUM_ENCODING);

    return offset + T7_EOBI_APPL_SEQ_NUM_SIZE;
}

/* Appl Seq Reset Indicator */
#define T7_EOBI_APPL_SEQ_RESET_INDICATOR_NAME        "Appl Seq Reset Indicator"
#define T7_EOBI_APPL_SEQ_RESET_INDICATOR_DESCRIPTION "Indicates whether Application Sequence Number was reset for this Market Segment"
#define T7_EOBI_APPL_SEQ_RESET_INDICATOR_FIX         28841
#define T7_EOBI_APPL_SEQ_RESET_INDICATOR_FILTER      "t7.eobi.applseqresetindicator"
#define T7_EOBI_APPL_SEQ_RESET_INDICATOR_TYPE        FT_UINT8
#define T7_EOBI_APPL_SEQ_RESET_INDICATOR_DISPLAY     BASE_CUSTOM
#define T7_EOBI_APPL_SEQ_RESET_INDICATOR_MASK        0x0
#define T7_EOBI_APPL_SEQ_RESET_INDICATOR_ENCODING    ENC_LITTLE_ENDIAN
#define T7_EOBI_APPL_SEQ_RESET_INDICATOR_SIZE        1

static const value_string t7_eobi_appl_seq_reset_indicator_vals[] = {
    { 0, "No Reset" },
    { 1, "Reset" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_appl_seq_reset_indicator(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_appl_seq_reset_indicator_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_appl_seq_reset_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_appl_seq_reset_indicator, tvb, offset, T7_EOBI_APPL_SEQ_RESET_INDICATOR_SIZE, T7_EOBI_APPL_SEQ_RESET_INDICATOR_ENCODING);

    return offset + T7_EOBI_APPL_SEQ_RESET_INDICATOR_SIZE;
}

/* Bid Ord Type */
#define T7_EOBI_BID_ORD_TYPE_NAME     "Bid Ord Type"
#define T7_EOBI_BID_ORD_TYPE_FIX      28784
#define T7_EOBI_BID_ORD_TYPE_FILTER   "t7.eobi.bidordtype"
#define T7_EOBI_BID_ORD_TYPE_TYPE     FT_UINT8
#define T7_EOBI_BID_ORD_TYPE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_BID_ORD_TYPE_MASK     0x0
#define T7_EOBI_BID_ORD_TYPE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_BID_ORD_TYPE_SIZE     1

static const value_string t7_eobi_bid_ord_type_vals[] = {
    { 1, "Market" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_bid_ord_type(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_bid_ord_type_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_bid_ord_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_bid_ord_type, tvb, offset, T7_EOBI_BID_ORD_TYPE_SIZE, T7_EOBI_BID_ORD_TYPE_ENCODING);

    return offset + T7_EOBI_BID_ORD_TYPE_SIZE;
}

/* Bid Px */
#define T7_EOBI_BID_PX_NAME     "Bid Px"
#define T7_EOBI_BID_PX_FIX      132
#define T7_EOBI_BID_PX_FILTER   "t7.eobi.bidpx"
#define T7_EOBI_BID_PX_TYPE     FT_INT64
#define T7_EOBI_BID_PX_DISPLAY  BASE_CUSTOM
#define T7_EOBI_BID_PX_MASK     0x0
#define T7_EOBI_BID_PX_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_BID_PX_SIZE     8

static unsigned
parse_t7_eobi_bid_px(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_bid_px, tvb, offset, T7_EOBI_BID_PX_SIZE, T7_EOBI_BID_PX_ENCODING);

    return offset + T7_EOBI_BID_PX_SIZE;
}

/* Bid Size */
#define T7_EOBI_BID_SIZE_NAME     "Bid Size"
#define T7_EOBI_BID_SIZE_FIX      134
#define T7_EOBI_BID_SIZE_FILTER   "t7.eobi.bidsize"
#define T7_EOBI_BID_SIZE_TYPE     FT_INT64
#define T7_EOBI_BID_SIZE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_BID_SIZE_MASK     0x0
#define T7_EOBI_BID_SIZE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_BID_SIZE_SIZE     8

static unsigned
parse_t7_eobi_bid_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_bid_size, tvb, offset, T7_EOBI_BID_SIZE_SIZE, T7_EOBI_BID_SIZE_ENCODING);

    return offset + T7_EOBI_BID_SIZE_SIZE;
}

/* Bid Size V61 */
#define T7_EOBI_BID_SIZE_V61_NAME     "Bid Size"
#define T7_EOBI_BID_SIZE_V61_FIX      134
#define T7_EOBI_BID_SIZE_V61_FILTER   "t7.eobi.bidsize"
#define T7_EOBI_BID_SIZE_V61_TYPE     FT_INT32
#define T7_EOBI_BID_SIZE_V61_DISPLAY  BASE_CUSTOM
#define T7_EOBI_BID_SIZE_V61_MASK     0x0
#define T7_EOBI_BID_SIZE_V61_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_BID_SIZE_V61_SIZE     4

static unsigned
parse_t7_eobi_bid_size_v61(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_bid_size_v61, tvb, offset, T7_EOBI_BID_SIZE_V61_SIZE, T7_EOBI_BID_SIZE_V61_ENCODING);

    return offset + T7_EOBI_BID_SIZE_V61_SIZE;
}

/* Body Len */
#define T7_EOBI_BODY_LEN_NAME        "Body Len"
#define T7_EOBI_BODY_LEN_DESCRIPTION "Total packet body length in bytes (header + messages)"
#define T7_EOBI_BODY_LEN_FIX         9
#define T7_EOBI_BODY_LEN_FILTER      "t7.eobi.bodylen"
#define T7_EOBI_BODY_LEN_TYPE        FT_UINT16
#define T7_EOBI_BODY_LEN_DISPLAY     BASE_CUSTOM
#define T7_EOBI_BODY_LEN_MASK        0x0
#define T7_EOBI_BODY_LEN_ENCODING    ENC_LITTLE_ENDIAN
#define T7_EOBI_BODY_LEN_SIZE        2

static unsigned
parse_t7_eobi_body_len(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_body_len, tvb, offset, T7_EOBI_BODY_LEN_SIZE, T7_EOBI_BODY_LEN_ENCODING);

    return offset + T7_EOBI_BODY_LEN_SIZE;
}

/* Completion Indicator */
#define T7_EOBI_COMPLETION_INDICATOR_NAME        "Completion Indicator"
#define T7_EOBI_COMPLETION_INDICATOR_DESCRIPTION "End-of-event marker (0 = more to follow, 1 = last packet of event)"
#define T7_EOBI_COMPLETION_INDICATOR_FIX         6228
#define T7_EOBI_COMPLETION_INDICATOR_FILTER      "t7.eobi.completionindicator"
#define T7_EOBI_COMPLETION_INDICATOR_TYPE        FT_UINT8
#define T7_EOBI_COMPLETION_INDICATOR_DISPLAY     BASE_CUSTOM
#define T7_EOBI_COMPLETION_INDICATOR_MASK        0x0
#define T7_EOBI_COMPLETION_INDICATOR_ENCODING    ENC_LITTLE_ENDIAN
#define T7_EOBI_COMPLETION_INDICATOR_SIZE        1

static const value_string t7_eobi_completion_indicator_vals[] = {
    { 0, "Incomplete" },
    { 1, "Complete" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_completion_indicator(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_completion_indicator_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_completion_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_completion_indicator, tvb, offset, T7_EOBI_COMPLETION_INDICATOR_SIZE, T7_EOBI_COMPLETION_INDICATOR_ENCODING);

    return offset + T7_EOBI_COMPLETION_INDICATOR_SIZE;
}

/* Contract Date */
#define T7_EOBI_CONTRACT_DATE_NAME     "Contract Date"
#define T7_EOBI_CONTRACT_DATE_FIX      30866
#define T7_EOBI_CONTRACT_DATE_FILTER   "t7.eobi.contractdate"
#define T7_EOBI_CONTRACT_DATE_TYPE     FT_UINT32
#define T7_EOBI_CONTRACT_DATE_DISPLAY  BASE_DEC
#define T7_EOBI_CONTRACT_DATE_MASK     0x0
#define T7_EOBI_CONTRACT_DATE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_CONTRACT_DATE_SIZE     4

static unsigned
parse_t7_eobi_contract_date(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    uint64_t value = tvb_get_letohl(tvb, offset);

    if (value == 0xFFFFFFFF) {
        proto_tree_add_uint_format_value(tree, hf_t7_eobi_contract_date, tvb, offset, T7_EOBI_CONTRACT_DATE_SIZE, (uint32_t)value, "%s", "No Value");

        return offset + T7_EOBI_CONTRACT_DATE_SIZE;
    }

    proto_tree_add_uint_format_value(tree, hf_t7_eobi_contract_date, tvb, offset, T7_EOBI_CONTRACT_DATE_SIZE, (uint32_t)value, "%04u-%02u-%02u", (unsigned)(value / 10000), (unsigned)(value / 100 % 100), (unsigned)(value % 100));

    return offset + T7_EOBI_CONTRACT_DATE_SIZE;
}

/* Cross Request Type */
#define T7_EOBI_CROSS_REQUEST_TYPE_NAME     "Cross Request Type"
#define T7_EOBI_CROSS_REQUEST_TYPE_FIX      28771
#define T7_EOBI_CROSS_REQUEST_TYPE_FILTER   "t7.eobi.crossrequesttype"
#define T7_EOBI_CROSS_REQUEST_TYPE_TYPE     FT_UINT8
#define T7_EOBI_CROSS_REQUEST_TYPE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_CROSS_REQUEST_TYPE_MASK     0x0
#define T7_EOBI_CROSS_REQUEST_TYPE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_CROSS_REQUEST_TYPE_SIZE     1

static const value_string t7_eobi_cross_request_type_vals[] = {
    { 1, "Cross Announcement" },
    { 2, "Liquidity Improvement Cross" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_cross_request_type(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_cross_request_type_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_cross_request_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_cross_request_type, tvb, offset, T7_EOBI_CROSS_REQUEST_TYPE_SIZE, T7_EOBI_CROSS_REQUEST_TYPE_ENCODING);

    return offset + T7_EOBI_CROSS_REQUEST_TYPE_SIZE;
}

/* DSCP */
#define T7_EOBI_DSCP_NAME        "DSCP"
#define T7_EOBI_DSCP_DESCRIPTION "Copy of DSCP from IP protocol header"
#define T7_EOBI_DSCP_FIX         25204
#define T7_EOBI_DSCP_FILTER      "t7.eobi.dscp"
#define T7_EOBI_DSCP_TYPE        FT_UINT8
#define T7_EOBI_DSCP_DISPLAY     BASE_CUSTOM
#define T7_EOBI_DSCP_MASK        0x0
#define T7_EOBI_DSCP_ENCODING    ENC_LITTLE_ENDIAN
#define T7_EOBI_DSCP_SIZE        1

static unsigned
parse_t7_eobi_dscp(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_dscp, tvb, offset, T7_EOBI_DSCP_SIZE, T7_EOBI_DSCP_ENCODING);

    return offset + T7_EOBI_DSCP_SIZE;
}

/* Display Qty */
#define T7_EOBI_DISPLAY_QTY_NAME     "Display Qty"
#define T7_EOBI_DISPLAY_QTY_FIX      1138
#define T7_EOBI_DISPLAY_QTY_FILTER   "t7.eobi.displayqty"
#define T7_EOBI_DISPLAY_QTY_TYPE     FT_INT64
#define T7_EOBI_DISPLAY_QTY_DISPLAY  BASE_CUSTOM
#define T7_EOBI_DISPLAY_QTY_MASK     0x0
#define T7_EOBI_DISPLAY_QTY_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_DISPLAY_QTY_SIZE     8

static unsigned
parse_t7_eobi_display_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_display_qty, tvb, offset, T7_EOBI_DISPLAY_QTY_SIZE, T7_EOBI_DISPLAY_QTY_ENCODING);

    return offset + T7_EOBI_DISPLAY_QTY_SIZE;
}

/* Display Qty V61 */
#define T7_EOBI_DISPLAY_QTY_V61_NAME     "Display Qty"
#define T7_EOBI_DISPLAY_QTY_V61_FIX      1138
#define T7_EOBI_DISPLAY_QTY_V61_FILTER   "t7.eobi.displayqty"
#define T7_EOBI_DISPLAY_QTY_V61_TYPE     FT_INT32
#define T7_EOBI_DISPLAY_QTY_V61_DISPLAY  BASE_CUSTOM
#define T7_EOBI_DISPLAY_QTY_V61_MASK     0x0
#define T7_EOBI_DISPLAY_QTY_V61_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_DISPLAY_QTY_V61_SIZE     4

static unsigned
parse_t7_eobi_display_qty_v61(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_display_qty_v61, tvb, offset, T7_EOBI_DISPLAY_QTY_V61_SIZE, T7_EOBI_DISPLAY_QTY_V61_ENCODING);

    return offset + T7_EOBI_DISPLAY_QTY_V61_SIZE;
}

/* Exec Id */
#define T7_EOBI_EXEC_ID_NAME     "Exec Id"
#define T7_EOBI_EXEC_ID_FIX      17
#define T7_EOBI_EXEC_ID_FILTER   "t7.eobi.execid"
#define T7_EOBI_EXEC_ID_TYPE     FT_ABSOLUTE_TIME
#define T7_EOBI_EXEC_ID_DISPLAY  ABSOLUTE_TIME_UTC
#define T7_EOBI_EXEC_ID_MASK     0x0
#define T7_EOBI_EXEC_ID_ENCODING ENC_TIME_NSECS | ENC_LITTLE_ENDIAN
#define T7_EOBI_EXEC_ID_SIZE     8

static unsigned
parse_t7_eobi_exec_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if ((int64_t)tvb_get_letoh64(tvb, offset) == 0xFFFFFFFFFFFFFFFF) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_t7_eobi_exec_id, tvb, offset, T7_EOBI_EXEC_ID_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_t7_eobi_exec_id, tvb, offset, T7_EOBI_EXEC_ID_SIZE, T7_EOBI_EXEC_ID_ENCODING);
    }

    return offset + T7_EOBI_EXEC_ID_SIZE;
}

/* Exercise Style */
#define T7_EOBI_EXERCISE_STYLE_NAME     "Exercise Style"
#define T7_EOBI_EXERCISE_STYLE_FIX      1194
#define T7_EOBI_EXERCISE_STYLE_FILTER   "t7.eobi.exercisestyle"
#define T7_EOBI_EXERCISE_STYLE_TYPE     FT_UINT8
#define T7_EOBI_EXERCISE_STYLE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_EXERCISE_STYLE_MASK     0x0
#define T7_EOBI_EXERCISE_STYLE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_EXERCISE_STYLE_SIZE     1

static const value_string t7_eobi_exercise_style_vals[] = {
    { 0, "European" },
    { 1, "American" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_exercise_style(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_exercise_style_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_exercise_style(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_exercise_style, tvb, offset, T7_EOBI_EXERCISE_STYLE_SIZE, T7_EOBI_EXERCISE_STYLE_ENCODING);

    return offset + T7_EOBI_EXERCISE_STYLE_SIZE;
}

/* Fast Market Indicator */
#define T7_EOBI_FAST_MARKET_INDICATOR_NAME     "Fast Market Indicator"
#define T7_EOBI_FAST_MARKET_INDICATOR_FIX      2447
#define T7_EOBI_FAST_MARKET_INDICATOR_FILTER   "t7.eobi.fastmarketindicator"
#define T7_EOBI_FAST_MARKET_INDICATOR_TYPE     FT_UINT8
#define T7_EOBI_FAST_MARKET_INDICATOR_DISPLAY  BASE_CUSTOM
#define T7_EOBI_FAST_MARKET_INDICATOR_MASK     0x0
#define T7_EOBI_FAST_MARKET_INDICATOR_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_FAST_MARKET_INDICATOR_SIZE     1

static const value_string t7_eobi_fast_market_indicator_vals[] = {
    { 0, "No" },
    { 1, "Yes" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_fast_market_indicator(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_fast_market_indicator_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_fast_market_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_fast_market_indicator, tvb, offset, T7_EOBI_FAST_MARKET_INDICATOR_SIZE, T7_EOBI_FAST_MARKET_INDICATOR_ENCODING);

    return offset + T7_EOBI_FAST_MARKET_INDICATOR_SIZE;
}

/* Hhi Indicator */
#define T7_EOBI_HHI_INDICATOR_NAME     "Hhi Indicator"
#define T7_EOBI_HHI_INDICATOR_FIX      25228
#define T7_EOBI_HHI_INDICATOR_FILTER   "t7.eobi.hhiindicator"
#define T7_EOBI_HHI_INDICATOR_TYPE     FT_INT8
#define T7_EOBI_HHI_INDICATOR_DISPLAY  BASE_CUSTOM
#define T7_EOBI_HHI_INDICATOR_MASK     0x0
#define T7_EOBI_HHI_INDICATOR_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_HHI_INDICATOR_SIZE     1

static const value_string t7_eobi_hhi_indicator_vals[] = {
    { -1, "No Update" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_hhi_indicator(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0x80) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_hhi_indicator_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_hhi_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_hhi_indicator, tvb, offset, T7_EOBI_HHI_INDICATOR_SIZE, T7_EOBI_HHI_INDICATOR_ENCODING);

    return offset + T7_EOBI_HHI_INDICATOR_SIZE;
}

/* High Px */
#define T7_EOBI_HIGH_PX_NAME     "High Px"
#define T7_EOBI_HIGH_PX_FIX      332
#define T7_EOBI_HIGH_PX_FILTER   "t7.eobi.highpx"
#define T7_EOBI_HIGH_PX_TYPE     FT_INT64
#define T7_EOBI_HIGH_PX_DISPLAY  BASE_CUSTOM
#define T7_EOBI_HIGH_PX_MASK     0x0
#define T7_EOBI_HIGH_PX_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_HIGH_PX_SIZE     8

static unsigned
parse_t7_eobi_high_px(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_high_px, tvb, offset, T7_EOBI_HIGH_PX_SIZE, T7_EOBI_HIGH_PX_ENCODING);

    return offset + T7_EOBI_HIGH_PX_SIZE;
}

/* Imbalance Qty */
#define T7_EOBI_IMBALANCE_QTY_NAME     "Imbalance Qty"
#define T7_EOBI_IMBALANCE_QTY_FIX      28893
#define T7_EOBI_IMBALANCE_QTY_FILTER   "t7.eobi.imbalanceqty"
#define T7_EOBI_IMBALANCE_QTY_TYPE     FT_INT64
#define T7_EOBI_IMBALANCE_QTY_DISPLAY  BASE_CUSTOM
#define T7_EOBI_IMBALANCE_QTY_MASK     0x0
#define T7_EOBI_IMBALANCE_QTY_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_IMBALANCE_QTY_SIZE     8

static unsigned
parse_t7_eobi_imbalance_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_imbalance_qty, tvb, offset, T7_EOBI_IMBALANCE_QTY_SIZE, T7_EOBI_IMBALANCE_QTY_ENCODING);

    return offset + T7_EOBI_IMBALANCE_QTY_SIZE;
}

/* Imbalance Qty V61 */
#define T7_EOBI_IMBALANCE_QTY_V61_NAME     "Imbalance Qty"
#define T7_EOBI_IMBALANCE_QTY_V61_FIX      28893
#define T7_EOBI_IMBALANCE_QTY_V61_FILTER   "t7.eobi.imbalanceqty"
#define T7_EOBI_IMBALANCE_QTY_V61_TYPE     FT_INT32
#define T7_EOBI_IMBALANCE_QTY_V61_DISPLAY  BASE_CUSTOM
#define T7_EOBI_IMBALANCE_QTY_V61_MASK     0x0
#define T7_EOBI_IMBALANCE_QTY_V61_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_IMBALANCE_QTY_V61_SIZE     4

static unsigned
parse_t7_eobi_imbalance_qty_v61(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_imbalance_qty_v61, tvb, offset, T7_EOBI_IMBALANCE_QTY_V61_SIZE, T7_EOBI_IMBALANCE_QTY_V61_ENCODING);

    return offset + T7_EOBI_IMBALANCE_QTY_V61_SIZE;
}

/* Implied Market Indicator */
#define T7_EOBI_IMPLIED_MARKET_INDICATOR_NAME     "Implied Market Indicator"
#define T7_EOBI_IMPLIED_MARKET_INDICATOR_FIX      1144
#define T7_EOBI_IMPLIED_MARKET_INDICATOR_FILTER   "t7.eobi.impliedmarketindicator"
#define T7_EOBI_IMPLIED_MARKET_INDICATOR_TYPE     FT_UINT8
#define T7_EOBI_IMPLIED_MARKET_INDICATOR_DISPLAY  BASE_CUSTOM
#define T7_EOBI_IMPLIED_MARKET_INDICATOR_MASK     0x0
#define T7_EOBI_IMPLIED_MARKET_INDICATOR_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_IMPLIED_MARKET_INDICATOR_SIZE     1

static const value_string t7_eobi_implied_market_indicator_vals[] = {
    { 0, "Not Implied" },
    { 3, "Implied In Out" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_implied_market_indicator(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_implied_market_indicator_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_implied_market_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_implied_market_indicator, tvb, offset, T7_EOBI_IMPLIED_MARKET_INDICATOR_SIZE, T7_EOBI_IMPLIED_MARKET_INDICATOR_ENCODING);

    return offset + T7_EOBI_IMPLIED_MARKET_INDICATOR_SIZE;
}

/* Input Source */
#define T7_EOBI_INPUT_SOURCE_NAME     "Input Source"
#define T7_EOBI_INPUT_SOURCE_FIX      979
#define T7_EOBI_INPUT_SOURCE_FILTER   "t7.eobi.inputsource"
#define T7_EOBI_INPUT_SOURCE_TYPE     FT_UINT8
#define T7_EOBI_INPUT_SOURCE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_INPUT_SOURCE_MASK     0x0
#define T7_EOBI_INPUT_SOURCE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_INPUT_SOURCE_SIZE     1

static const value_string t7_eobi_input_source_vals[] = {
    { 1, "Clip Client Broker" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_input_source(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_input_source_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_input_source(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_input_source, tvb, offset, T7_EOBI_INPUT_SOURCE_SIZE, T7_EOBI_INPUT_SOURCE_ENCODING);

    return offset + T7_EOBI_INPUT_SOURCE_SIZE;
}

/* Instrument Scope Product Complex */
#define T7_EOBI_INSTRUMENT_SCOPE_PRODUCT_COMPLEX_NAME     "Instrument Scope Product Complex"
#define T7_EOBI_INSTRUMENT_SCOPE_PRODUCT_COMPLEX_FIX      1544
#define T7_EOBI_INSTRUMENT_SCOPE_PRODUCT_COMPLEX_FILTER   "t7.eobi.instrumentscopeproductcomplex"
#define T7_EOBI_INSTRUMENT_SCOPE_PRODUCT_COMPLEX_TYPE     FT_UINT8
#define T7_EOBI_INSTRUMENT_SCOPE_PRODUCT_COMPLEX_DISPLAY  BASE_CUSTOM
#define T7_EOBI_INSTRUMENT_SCOPE_PRODUCT_COMPLEX_MASK     0x0
#define T7_EOBI_INSTRUMENT_SCOPE_PRODUCT_COMPLEX_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_INSTRUMENT_SCOPE_PRODUCT_COMPLEX_SIZE     1

static const value_string t7_eobi_instrument_scope_product_complex_vals[] = {
    { 1, "Simple Instrument" },
    { 2, "Standard Option Strategy" },
    { 3, "Non Standard Option Strategy" },
    { 4, "Volatility Strategy" },
    { 5, "Futures Spread" },
    { 6, "Inter Product Spread" },
    { 7, "Standard Futures Strategy" },
    { 8, "Pack And Bundle" },
    { 9, "Strip" },
    { 10, "Flexible Instrument" },
    { 11, "Commodity Strip" },
    { 12, "Scaled Simple Instrument" },
    { 13, "Non Standard Volatility Strategy" },
    { 14, "Total Return Future Strategy" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_instrument_scope_product_complex(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_instrument_scope_product_complex_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_instrument_scope_product_complex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_instrument_scope_product_complex, tvb, offset, T7_EOBI_INSTRUMENT_SCOPE_PRODUCT_COMPLEX_SIZE, T7_EOBI_INSTRUMENT_SCOPE_PRODUCT_COMPLEX_ENCODING);

    return offset + T7_EOBI_INSTRUMENT_SCOPE_PRODUCT_COMPLEX_SIZE;
}

/* Last Fragment */
#define T7_EOBI_LAST_FRAGMENT_NAME     "Last Fragment"
#define T7_EOBI_LAST_FRAGMENT_FIX      893
#define T7_EOBI_LAST_FRAGMENT_FILTER   "t7.eobi.lastfragment"
#define T7_EOBI_LAST_FRAGMENT_TYPE     FT_UINT8
#define T7_EOBI_LAST_FRAGMENT_DISPLAY  BASE_CUSTOM
#define T7_EOBI_LAST_FRAGMENT_MASK     0x0
#define T7_EOBI_LAST_FRAGMENT_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_LAST_FRAGMENT_SIZE     1

static const value_string t7_eobi_last_fragment_vals[] = {
    { 0, "N" },
    { 1, "Y" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_last_fragment(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_last_fragment_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_last_fragment(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_last_fragment, tvb, offset, T7_EOBI_LAST_FRAGMENT_SIZE, T7_EOBI_LAST_FRAGMENT_ENCODING);

    return offset + T7_EOBI_LAST_FRAGMENT_SIZE;
}

/* Last Msg Seq Num Processed */
#define T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_NAME        "Last Msg Seq Num Processed"
#define T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_DESCRIPTION "Last message sequence number that was processed, regardless of message type"
#define T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_FIX         369
#define T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_FILTER      "t7.eobi.lastmsgseqnumprocessed"
#define T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_TYPE        FT_UINT32
#define T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_DISPLAY     BASE_CUSTOM
#define T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_MASK        0x0
#define T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_ENCODING    ENC_LITTLE_ENDIAN
#define T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_SIZE        4

static unsigned
parse_t7_eobi_last_msg_seq_num_processed(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_last_msg_seq_num_processed, tvb, offset, T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_SIZE, T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_ENCODING);

    return offset + T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_SIZE;
}

/* Last Px */
#define T7_EOBI_LAST_PX_NAME     "Last Px"
#define T7_EOBI_LAST_PX_FIX      31
#define T7_EOBI_LAST_PX_FILTER   "t7.eobi.lastpx"
#define T7_EOBI_LAST_PX_TYPE     FT_INT64
#define T7_EOBI_LAST_PX_DISPLAY  BASE_CUSTOM
#define T7_EOBI_LAST_PX_MASK     0x0
#define T7_EOBI_LAST_PX_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_LAST_PX_SIZE     8

static unsigned
parse_t7_eobi_last_px(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_last_px, tvb, offset, T7_EOBI_LAST_PX_SIZE, T7_EOBI_LAST_PX_ENCODING);

    return offset + T7_EOBI_LAST_PX_SIZE;
}

/* Last Qty */
#define T7_EOBI_LAST_QTY_NAME        "Last Qty"
#define T7_EOBI_LAST_QTY_DESCRIPTION "Total executed matched quantity of this match event"
#define T7_EOBI_LAST_QTY_FIX         32
#define T7_EOBI_LAST_QTY_FILTER      "t7.eobi.lastqty"
#define T7_EOBI_LAST_QTY_TYPE        FT_INT64
#define T7_EOBI_LAST_QTY_DISPLAY     BASE_CUSTOM
#define T7_EOBI_LAST_QTY_MASK        0x0
#define T7_EOBI_LAST_QTY_ENCODING    ENC_LITTLE_ENDIAN
#define T7_EOBI_LAST_QTY_SIZE        8

static unsigned
parse_t7_eobi_last_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_last_qty, tvb, offset, T7_EOBI_LAST_QTY_SIZE, T7_EOBI_LAST_QTY_ENCODING);

    return offset + T7_EOBI_LAST_QTY_SIZE;
}

/* Last Qty V61 */
#define T7_EOBI_LAST_QTY_V61_NAME        "Last Qty"
#define T7_EOBI_LAST_QTY_V61_DESCRIPTION "Total executed matched quantity of this match event"
#define T7_EOBI_LAST_QTY_V61_FIX         32
#define T7_EOBI_LAST_QTY_V61_FILTER      "t7.eobi.lastqty"
#define T7_EOBI_LAST_QTY_V61_TYPE        FT_INT32
#define T7_EOBI_LAST_QTY_V61_DISPLAY     BASE_CUSTOM
#define T7_EOBI_LAST_QTY_V61_MASK        0x0
#define T7_EOBI_LAST_QTY_V61_ENCODING    ENC_LITTLE_ENDIAN
#define T7_EOBI_LAST_QTY_V61_SIZE        4

static unsigned
parse_t7_eobi_last_qty_v61(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_last_qty_v61, tvb, offset, T7_EOBI_LAST_QTY_V61_SIZE, T7_EOBI_LAST_QTY_V61_ENCODING);

    return offset + T7_EOBI_LAST_QTY_V61_SIZE;
}

/* Last Update Time */
#define T7_EOBI_LAST_UPDATE_TIME_NAME     "Last Update Time"
#define T7_EOBI_LAST_UPDATE_TIME_FIX      779
#define T7_EOBI_LAST_UPDATE_TIME_FILTER   "t7.eobi.lastupdatetime"
#define T7_EOBI_LAST_UPDATE_TIME_TYPE     FT_ABSOLUTE_TIME
#define T7_EOBI_LAST_UPDATE_TIME_DISPLAY  ABSOLUTE_TIME_UTC
#define T7_EOBI_LAST_UPDATE_TIME_MASK     0x0
#define T7_EOBI_LAST_UPDATE_TIME_ENCODING ENC_TIME_NSECS | ENC_LITTLE_ENDIAN
#define T7_EOBI_LAST_UPDATE_TIME_SIZE     8

static unsigned
parse_t7_eobi_last_update_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if ((int64_t)tvb_get_letoh64(tvb, offset) == 0xFFFFFFFFFFFFFFFF) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_t7_eobi_last_update_time, tvb, offset, T7_EOBI_LAST_UPDATE_TIME_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_t7_eobi_last_update_time, tvb, offset, T7_EOBI_LAST_UPDATE_TIME_SIZE, T7_EOBI_LAST_UPDATE_TIME_ENCODING);
    }

    return offset + T7_EOBI_LAST_UPDATE_TIME_SIZE;
}

/* Leg Price */
#define T7_EOBI_LEG_PRICE_NAME     "Leg Price"
#define T7_EOBI_LEG_PRICE_FIX      566
#define T7_EOBI_LEG_PRICE_FILTER   "t7.eobi.legprice"
#define T7_EOBI_LEG_PRICE_TYPE     FT_INT64
#define T7_EOBI_LEG_PRICE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_LEG_PRICE_MASK     0x0
#define T7_EOBI_LEG_PRICE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_LEG_PRICE_SIZE     8

static unsigned
parse_t7_eobi_leg_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_leg_price, tvb, offset, T7_EOBI_LEG_PRICE_SIZE, T7_EOBI_LEG_PRICE_ENCODING);

    return offset + T7_EOBI_LEG_PRICE_SIZE;
}

/* Leg Ratio Multiplier */
#define T7_EOBI_LEG_RATIO_MULTIPLIER_NAME     "Leg Ratio Multiplier"
#define T7_EOBI_LEG_RATIO_MULTIPLIER_FIX      28900
#define T7_EOBI_LEG_RATIO_MULTIPLIER_FILTER   "t7.eobi.legratiomultiplier"
#define T7_EOBI_LEG_RATIO_MULTIPLIER_TYPE     FT_UINT32
#define T7_EOBI_LEG_RATIO_MULTIPLIER_DISPLAY  BASE_CUSTOM
#define T7_EOBI_LEG_RATIO_MULTIPLIER_MASK     0x0
#define T7_EOBI_LEG_RATIO_MULTIPLIER_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_LEG_RATIO_MULTIPLIER_SIZE     4

static unsigned
parse_t7_eobi_leg_ratio_multiplier(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_leg_ratio_multiplier, tvb, offset, T7_EOBI_LEG_RATIO_MULTIPLIER_SIZE, T7_EOBI_LEG_RATIO_MULTIPLIER_ENCODING);

    return offset + T7_EOBI_LEG_RATIO_MULTIPLIER_SIZE;
}

/* Leg Ratio Qty */
#define T7_EOBI_LEG_RATIO_QTY_NAME     "Leg Ratio Qty"
#define T7_EOBI_LEG_RATIO_QTY_FIX      623
#define T7_EOBI_LEG_RATIO_QTY_FILTER   "t7.eobi.legratioqty"
#define T7_EOBI_LEG_RATIO_QTY_TYPE     FT_INT32
#define T7_EOBI_LEG_RATIO_QTY_DISPLAY  BASE_CUSTOM
#define T7_EOBI_LEG_RATIO_QTY_MASK     0x0
#define T7_EOBI_LEG_RATIO_QTY_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_LEG_RATIO_QTY_SIZE     4

static unsigned
parse_t7_eobi_leg_ratio_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_leg_ratio_qty, tvb, offset, T7_EOBI_LEG_RATIO_QTY_SIZE, T7_EOBI_LEG_RATIO_QTY_ENCODING);

    return offset + T7_EOBI_LEG_RATIO_QTY_SIZE;
}

/* Leg Security Id */
#define T7_EOBI_LEG_SECURITY_ID_NAME     "Leg Security Id"
#define T7_EOBI_LEG_SECURITY_ID_FIX      602
#define T7_EOBI_LEG_SECURITY_ID_FILTER   "t7.eobi.legsecurityid"
#define T7_EOBI_LEG_SECURITY_ID_TYPE     FT_INT64
#define T7_EOBI_LEG_SECURITY_ID_DISPLAY  BASE_CUSTOM
#define T7_EOBI_LEG_SECURITY_ID_MASK     0x0
#define T7_EOBI_LEG_SECURITY_ID_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_LEG_SECURITY_ID_SIZE     8

static unsigned
parse_t7_eobi_leg_security_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_leg_security_id, tvb, offset, T7_EOBI_LEG_SECURITY_ID_SIZE, T7_EOBI_LEG_SECURITY_ID_ENCODING);

    return offset + T7_EOBI_LEG_SECURITY_ID_SIZE;
}

/* Leg Security Type */
#define T7_EOBI_LEG_SECURITY_TYPE_NAME     "Leg Security Type"
#define T7_EOBI_LEG_SECURITY_TYPE_FIX      609
#define T7_EOBI_LEG_SECURITY_TYPE_FILTER   "t7.eobi.legsecuritytype"
#define T7_EOBI_LEG_SECURITY_TYPE_TYPE     FT_UINT8
#define T7_EOBI_LEG_SECURITY_TYPE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_LEG_SECURITY_TYPE_MASK     0x0
#define T7_EOBI_LEG_SECURITY_TYPE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_LEG_SECURITY_TYPE_SIZE     1

static const value_string t7_eobi_leg_security_type_vals[] = {
    { 1, "Leg Security Multi Leg" },
    { 2, "Leg Security Underlying Leg" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_leg_security_type(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_leg_security_type_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_leg_security_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_leg_security_type, tvb, offset, T7_EOBI_LEG_SECURITY_TYPE_SIZE, T7_EOBI_LEG_SECURITY_TYPE_ENCODING);

    return offset + T7_EOBI_LEG_SECURITY_TYPE_SIZE;
}

/* Leg Side */
#define T7_EOBI_LEG_SIDE_NAME     "Leg Side"
#define T7_EOBI_LEG_SIDE_FIX      624
#define T7_EOBI_LEG_SIDE_FILTER   "t7.eobi.legside"
#define T7_EOBI_LEG_SIDE_TYPE     FT_UINT8
#define T7_EOBI_LEG_SIDE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_LEG_SIDE_MASK     0x0
#define T7_EOBI_LEG_SIDE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_LEG_SIDE_SIZE     1

static const value_string t7_eobi_leg_side_vals[] = {
    { 1, "Buy" },
    { 2, "Sell" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_leg_side(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_leg_side_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_leg_side(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_leg_side, tvb, offset, T7_EOBI_LEG_SIDE_SIZE, T7_EOBI_LEG_SIDE_ENCODING);

    return offset + T7_EOBI_LEG_SIDE_SIZE;
}

/* Leg Symbol */
#define T7_EOBI_LEG_SYMBOL_NAME     "Leg Symbol"
#define T7_EOBI_LEG_SYMBOL_FIX      600
#define T7_EOBI_LEG_SYMBOL_FILTER   "t7.eobi.legsymbol"
#define T7_EOBI_LEG_SYMBOL_TYPE     FT_INT32
#define T7_EOBI_LEG_SYMBOL_DISPLAY  BASE_CUSTOM
#define T7_EOBI_LEG_SYMBOL_MASK     0x0
#define T7_EOBI_LEG_SYMBOL_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_LEG_SYMBOL_SIZE     4

static unsigned
parse_t7_eobi_leg_symbol(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_leg_symbol, tvb, offset, T7_EOBI_LEG_SYMBOL_SIZE, T7_EOBI_LEG_SYMBOL_ENCODING);

    return offset + T7_EOBI_LEG_SYMBOL_SIZE;
}

/* Low Px */
#define T7_EOBI_LOW_PX_NAME     "Low Px"
#define T7_EOBI_LOW_PX_FIX      333
#define T7_EOBI_LOW_PX_FILTER   "t7.eobi.lowpx"
#define T7_EOBI_LOW_PX_TYPE     FT_INT64
#define T7_EOBI_LOW_PX_DISPLAY  BASE_CUSTOM
#define T7_EOBI_LOW_PX_MASK     0x0
#define T7_EOBI_LOW_PX_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_LOW_PX_SIZE     8

static unsigned
parse_t7_eobi_low_px(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_low_px, tvb, offset, T7_EOBI_LOW_PX_SIZE, T7_EOBI_LOW_PX_ENCODING);

    return offset + T7_EOBI_LOW_PX_SIZE;
}

/* Market Condition */
#define T7_EOBI_MARKET_CONDITION_NAME     "Market Condition"
#define T7_EOBI_MARKET_CONDITION_FIX      2705
#define T7_EOBI_MARKET_CONDITION_FILTER   "t7.eobi.marketcondition"
#define T7_EOBI_MARKET_CONDITION_TYPE     FT_UINT8
#define T7_EOBI_MARKET_CONDITION_DISPLAY  BASE_CUSTOM
#define T7_EOBI_MARKET_CONDITION_MASK     0x0
#define T7_EOBI_MARKET_CONDITION_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_MARKET_CONDITION_SIZE     1

static const value_string t7_eobi_market_condition_vals[] = {
    { 0, "Normal" },
    { 1, "Stressed" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_market_condition(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_market_condition_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_market_condition(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_market_condition, tvb, offset, T7_EOBI_MARKET_CONDITION_SIZE, T7_EOBI_MARKET_CONDITION_ENCODING);

    return offset + T7_EOBI_MARKET_CONDITION_SIZE;
}

/* Market Segment Id */
#define T7_EOBI_MARKET_SEGMENT_ID_NAME        "Market Segment Id"
#define T7_EOBI_MARKET_SEGMENT_ID_DESCRIPTION "Market Segment identifier for the partition"
#define T7_EOBI_MARKET_SEGMENT_ID_FIX         1300
#define T7_EOBI_MARKET_SEGMENT_ID_FILTER      "t7.eobi.marketsegmentid"
#define T7_EOBI_MARKET_SEGMENT_ID_TYPE        FT_INT32
#define T7_EOBI_MARKET_SEGMENT_ID_DISPLAY     BASE_CUSTOM
#define T7_EOBI_MARKET_SEGMENT_ID_MASK        0x0
#define T7_EOBI_MARKET_SEGMENT_ID_ENCODING    ENC_LITTLE_ENDIAN
#define T7_EOBI_MARKET_SEGMENT_ID_SIZE        4

static unsigned
parse_t7_eobi_market_segment_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_market_segment_id, tvb, offset, T7_EOBI_MARKET_SEGMENT_ID_SIZE, T7_EOBI_MARKET_SEGMENT_ID_ENCODING);

    return offset + T7_EOBI_MARKET_SEGMENT_ID_SIZE;
}

/* Mass Market Condition */
#define T7_EOBI_MASS_MARKET_CONDITION_NAME     "Mass Market Condition"
#define T7_EOBI_MASS_MARKET_CONDITION_FIX      28894
#define T7_EOBI_MASS_MARKET_CONDITION_FILTER   "t7.eobi.massmarketcondition"
#define T7_EOBI_MASS_MARKET_CONDITION_TYPE     FT_UINT8
#define T7_EOBI_MASS_MARKET_CONDITION_DISPLAY  BASE_CUSTOM
#define T7_EOBI_MASS_MARKET_CONDITION_MASK     0x0
#define T7_EOBI_MASS_MARKET_CONDITION_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_MASS_MARKET_CONDITION_SIZE     1

static const value_string t7_eobi_mass_market_condition_vals[] = {
    { 0, "Normal" },
    { 1, "Stressed" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_mass_market_condition(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_mass_market_condition_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_mass_market_condition(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_mass_market_condition, tvb, offset, T7_EOBI_MASS_MARKET_CONDITION_SIZE, T7_EOBI_MASS_MARKET_CONDITION_ENCODING);

    return offset + T7_EOBI_MASS_MARKET_CONDITION_SIZE;
}

/* Mass Sold Out Indicator */
#define T7_EOBI_MASS_SOLD_OUT_INDICATOR_NAME     "Mass Sold Out Indicator"
#define T7_EOBI_MASS_SOLD_OUT_INDICATOR_FIX      35155
#define T7_EOBI_MASS_SOLD_OUT_INDICATOR_FILTER   "t7.eobi.masssoldoutindicator"
#define T7_EOBI_MASS_SOLD_OUT_INDICATOR_TYPE     FT_UINT8
#define T7_EOBI_MASS_SOLD_OUT_INDICATOR_DISPLAY  BASE_CUSTOM
#define T7_EOBI_MASS_SOLD_OUT_INDICATOR_MASK     0x0
#define T7_EOBI_MASS_SOLD_OUT_INDICATOR_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_MASS_SOLD_OUT_INDICATOR_SIZE     1

static const value_string t7_eobi_mass_sold_out_indicator_vals[] = {
    { 1, "Sold Out" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_mass_sold_out_indicator(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_mass_sold_out_indicator_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_mass_sold_out_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_mass_sold_out_indicator, tvb, offset, T7_EOBI_MASS_SOLD_OUT_INDICATOR_SIZE, T7_EOBI_MASS_SOLD_OUT_INDICATOR_ENCODING);

    return offset + T7_EOBI_MASS_SOLD_OUT_INDICATOR_SIZE;
}

/* Match Sub Type */
#define T7_EOBI_MATCH_SUB_TYPE_NAME     "Match Sub Type"
#define T7_EOBI_MATCH_SUB_TYPE_FIX      28610
#define T7_EOBI_MATCH_SUB_TYPE_FILTER   "t7.eobi.matchsubtype"
#define T7_EOBI_MATCH_SUB_TYPE_TYPE     FT_UINT8
#define T7_EOBI_MATCH_SUB_TYPE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_MATCH_SUB_TYPE_MASK     0x0
#define T7_EOBI_MATCH_SUB_TYPE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_MATCH_SUB_TYPE_SIZE     1

static const value_string t7_eobi_match_sub_type_vals[] = {
    { 1, "Opening Auction" },
    { 2, "Closing Auction" },
    { 3, "Intraday Auction" },
    { 4, "Circuit Breaker Auction" },
    { 5, "Ipo Auction" },
    { 6, "Retail Auction Vola Trade" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_match_sub_type(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_match_sub_type_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_match_sub_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_match_sub_type, tvb, offset, T7_EOBI_MATCH_SUB_TYPE_SIZE, T7_EOBI_MATCH_SUB_TYPE_ENCODING);

    return offset + T7_EOBI_MATCH_SUB_TYPE_SIZE;
}

/* Match Type */
#define T7_EOBI_MATCH_TYPE_NAME     "Match Type"
#define T7_EOBI_MATCH_TYPE_FIX      574
#define T7_EOBI_MATCH_TYPE_FILTER   "t7.eobi.matchtype"
#define T7_EOBI_MATCH_TYPE_TYPE     FT_UINT8
#define T7_EOBI_MATCH_TYPE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_MATCH_TYPE_MASK     0x0
#define T7_EOBI_MATCH_TYPE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_MATCH_TYPE_SIZE     1

static const value_string t7_eobi_match_type_vals[] = {
    { 3, "Confirmed Trade Report" },
    { 5, "Cross Auction" },
    { 7, "Call Auction" },
    { 13, "Liquidity Improvement Cross" },
    { 14, "Continuous Auction" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_match_type(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_match_type_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_match_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_match_type, tvb, offset, T7_EOBI_MATCH_TYPE_SIZE, T7_EOBI_MATCH_TYPE_ENCODING);

    return offset + T7_EOBI_MATCH_TYPE_SIZE;
}

/* Maturity Date */
#define T7_EOBI_MATURITY_DATE_NAME     "Maturity Date"
#define T7_EOBI_MATURITY_DATE_FIX      541
#define T7_EOBI_MATURITY_DATE_FILTER   "t7.eobi.maturitydate"
#define T7_EOBI_MATURITY_DATE_TYPE     FT_UINT32
#define T7_EOBI_MATURITY_DATE_DISPLAY  BASE_DEC
#define T7_EOBI_MATURITY_DATE_MASK     0x0
#define T7_EOBI_MATURITY_DATE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_MATURITY_DATE_SIZE     4

static unsigned
parse_t7_eobi_maturity_date(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    uint64_t value = tvb_get_letohl(tvb, offset);

    if (value == 0xFFFFFFFF) {
        proto_tree_add_uint_format_value(tree, hf_t7_eobi_maturity_date, tvb, offset, T7_EOBI_MATURITY_DATE_SIZE, (uint32_t)value, "%s", "No Value");

        return offset + T7_EOBI_MATURITY_DATE_SIZE;
    }

    proto_tree_add_uint_format_value(tree, hf_t7_eobi_maturity_date, tvb, offset, T7_EOBI_MATURITY_DATE_SIZE, (uint32_t)value, "%04u-%02u-%02u", (unsigned)(value / 10000), (unsigned)(value / 100 % 100), (unsigned)(value % 100));

    return offset + T7_EOBI_MATURITY_DATE_SIZE;
}

/* Md Entry Px */
#define T7_EOBI_MD_ENTRY_PX_NAME     "Md Entry Px"
#define T7_EOBI_MD_ENTRY_PX_FIX      270
#define T7_EOBI_MD_ENTRY_PX_FILTER   "t7.eobi.mdentrypx"
#define T7_EOBI_MD_ENTRY_PX_TYPE     FT_INT64
#define T7_EOBI_MD_ENTRY_PX_DISPLAY  BASE_CUSTOM
#define T7_EOBI_MD_ENTRY_PX_MASK     0x0
#define T7_EOBI_MD_ENTRY_PX_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_MD_ENTRY_PX_SIZE     8

static unsigned
parse_t7_eobi_md_entry_px(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_md_entry_px, tvb, offset, T7_EOBI_MD_ENTRY_PX_SIZE, T7_EOBI_MD_ENTRY_PX_ENCODING);

    return offset + T7_EOBI_MD_ENTRY_PX_SIZE;
}

/* Md Entry Size */
#define T7_EOBI_MD_ENTRY_SIZE_NAME     "Md Entry Size"
#define T7_EOBI_MD_ENTRY_SIZE_FIX      271
#define T7_EOBI_MD_ENTRY_SIZE_FILTER   "t7.eobi.mdentrysize"
#define T7_EOBI_MD_ENTRY_SIZE_TYPE     FT_INT64
#define T7_EOBI_MD_ENTRY_SIZE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_MD_ENTRY_SIZE_MASK     0x0
#define T7_EOBI_MD_ENTRY_SIZE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_MD_ENTRY_SIZE_SIZE     8

static unsigned
parse_t7_eobi_md_entry_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_md_entry_size, tvb, offset, T7_EOBI_MD_ENTRY_SIZE_SIZE, T7_EOBI_MD_ENTRY_SIZE_ENCODING);

    return offset + T7_EOBI_MD_ENTRY_SIZE_SIZE;
}

/* Md Entry Size V61 */
#define T7_EOBI_MD_ENTRY_SIZE_V61_NAME     "Md Entry Size"
#define T7_EOBI_MD_ENTRY_SIZE_V61_FIX      271
#define T7_EOBI_MD_ENTRY_SIZE_V61_FILTER   "t7.eobi.mdentrysize"
#define T7_EOBI_MD_ENTRY_SIZE_V61_TYPE     FT_INT32
#define T7_EOBI_MD_ENTRY_SIZE_V61_DISPLAY  BASE_CUSTOM
#define T7_EOBI_MD_ENTRY_SIZE_V61_MASK     0x0
#define T7_EOBI_MD_ENTRY_SIZE_V61_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_MD_ENTRY_SIZE_V61_SIZE     4

static unsigned
parse_t7_eobi_md_entry_size_v61(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_md_entry_size_v61, tvb, offset, T7_EOBI_MD_ENTRY_SIZE_V61_SIZE, T7_EOBI_MD_ENTRY_SIZE_V61_ENCODING);

    return offset + T7_EOBI_MD_ENTRY_SIZE_V61_SIZE;
}

/* Md Entry Type */
#define T7_EOBI_MD_ENTRY_TYPE_NAME     "Md Entry Type"
#define T7_EOBI_MD_ENTRY_TYPE_FIX      269
#define T7_EOBI_MD_ENTRY_TYPE_FILTER   "t7.eobi.mdentrytype"
#define T7_EOBI_MD_ENTRY_TYPE_TYPE     FT_UINT8
#define T7_EOBI_MD_ENTRY_TYPE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_MD_ENTRY_TYPE_MASK     0x0
#define T7_EOBI_MD_ENTRY_TYPE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_MD_ENTRY_TYPE_SIZE     1

static const value_string t7_eobi_md_entry_type_vals[] = {
    { 2, "Trade" },
    { 4, "Opening Price" },
    { 5, "Closing Price" },
    { 7, "High Price" },
    { 8, "Low Price" },
    { 66, "Trade Volume" },
    { 101, "Previous Closing Price" },
    { 200, "Opening Auction" },
    { 201, "Intraday Auction" },
    { 202, "Circuit Breaker Auction" },
    { 203, "Closing Auction" },
    { 204, "Ipo Auction" },
    { 205, "Retail Auction" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_md_entry_type(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_md_entry_type_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_md_entry_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_md_entry_type, tvb, offset, T7_EOBI_MD_ENTRY_TYPE_SIZE, T7_EOBI_MD_ENTRY_TYPE_ENCODING);

    return offset + T7_EOBI_MD_ENTRY_TYPE_SIZE;
}

/* Md Origin Type */
#define T7_EOBI_MD_ORIGIN_TYPE_NAME     "Md Origin Type"
#define T7_EOBI_MD_ORIGIN_TYPE_FIX      1024
#define T7_EOBI_MD_ORIGIN_TYPE_FILTER   "t7.eobi.mdorigintype"
#define T7_EOBI_MD_ORIGIN_TYPE_TYPE     FT_UINT8
#define T7_EOBI_MD_ORIGIN_TYPE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_MD_ORIGIN_TYPE_MASK     0x0
#define T7_EOBI_MD_ORIGIN_TYPE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_MD_ORIGIN_TYPE_SIZE     1

static const value_string t7_eobi_md_origin_type_vals[] = {
    { 0, "Book" },
    { 1, "Off Book" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_md_origin_type(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_md_origin_type_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_md_origin_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_md_origin_type, tvb, offset, T7_EOBI_MD_ORIGIN_TYPE_SIZE, T7_EOBI_MD_ORIGIN_TYPE_ENCODING);

    return offset + T7_EOBI_MD_ORIGIN_TYPE_SIZE;
}

/* Msg Seq Num */
#define T7_EOBI_MSG_SEQ_NUM_NAME        "Msg Seq Num"
#define T7_EOBI_MSG_SEQ_NUM_DESCRIPTION "Per-packet sequence number; 0xFFFFFFFF for unsequenced packets (heartbeats)"
#define T7_EOBI_MSG_SEQ_NUM_FIX         34
#define T7_EOBI_MSG_SEQ_NUM_FILTER      "t7.eobi.msgseqnum"
#define T7_EOBI_MSG_SEQ_NUM_TYPE        FT_UINT32
#define T7_EOBI_MSG_SEQ_NUM_DISPLAY     BASE_CUSTOM
#define T7_EOBI_MSG_SEQ_NUM_MASK        0x0
#define T7_EOBI_MSG_SEQ_NUM_ENCODING    ENC_LITTLE_ENDIAN
#define T7_EOBI_MSG_SEQ_NUM_SIZE        4

static unsigned
parse_t7_eobi_msg_seq_num(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_msg_seq_num, tvb, offset, T7_EOBI_MSG_SEQ_NUM_SIZE, T7_EOBI_MSG_SEQ_NUM_ENCODING);

    return offset + T7_EOBI_MSG_SEQ_NUM_SIZE;
}

/* Multi Leg Price Model */
#define T7_EOBI_MULTI_LEG_PRICE_MODEL_NAME     "Multi Leg Price Model"
#define T7_EOBI_MULTI_LEG_PRICE_MODEL_FIX      28450
#define T7_EOBI_MULTI_LEG_PRICE_MODEL_FILTER   "t7.eobi.multilegpricemodel"
#define T7_EOBI_MULTI_LEG_PRICE_MODEL_TYPE     FT_UINT8
#define T7_EOBI_MULTI_LEG_PRICE_MODEL_DISPLAY  BASE_CUSTOM
#define T7_EOBI_MULTI_LEG_PRICE_MODEL_MASK     0x0
#define T7_EOBI_MULTI_LEG_PRICE_MODEL_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_MULTI_LEG_PRICE_MODEL_SIZE     1

static const value_string t7_eobi_multi_leg_price_model_vals[] = {
    { 0, "Standard" },
    { 1, "User Defined" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_multi_leg_price_model(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_multi_leg_price_model_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_multi_leg_price_model(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_multi_leg_price_model, tvb, offset, T7_EOBI_MULTI_LEG_PRICE_MODEL_SIZE, T7_EOBI_MULTI_LEG_PRICE_MODEL_ENCODING);

    return offset + T7_EOBI_MULTI_LEG_PRICE_MODEL_SIZE;
}

/* Multi Leg Reporting Type */
#define T7_EOBI_MULTI_LEG_REPORTING_TYPE_NAME     "Multi Leg Reporting Type"
#define T7_EOBI_MULTI_LEG_REPORTING_TYPE_FIX      442
#define T7_EOBI_MULTI_LEG_REPORTING_TYPE_FILTER   "t7.eobi.multilegreportingtype"
#define T7_EOBI_MULTI_LEG_REPORTING_TYPE_TYPE     FT_UINT8
#define T7_EOBI_MULTI_LEG_REPORTING_TYPE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_MULTI_LEG_REPORTING_TYPE_MASK     0x0
#define T7_EOBI_MULTI_LEG_REPORTING_TYPE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_MULTI_LEG_REPORTING_TYPE_SIZE     1

static const value_string t7_eobi_multi_leg_reporting_type_vals[] = {
    { 1, "Single Security" },
    { 2, "Individual Leg Of A Multi Leg Security" },
    { 3, "Multi Leg Security" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_multi_leg_reporting_type(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_multi_leg_reporting_type_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_multi_leg_reporting_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_multi_leg_reporting_type, tvb, offset, T7_EOBI_MULTI_LEG_REPORTING_TYPE_SIZE, T7_EOBI_MULTI_LEG_REPORTING_TYPE_ENCODING);

    return offset + T7_EOBI_MULTI_LEG_REPORTING_TYPE_SIZE;
}

/* No Legs */
#define T7_EOBI_NO_LEGS_NAME     "No Legs"
#define T7_EOBI_NO_LEGS_FIX      555
#define T7_EOBI_NO_LEGS_FILTER   "t7.eobi.nolegs"
#define T7_EOBI_NO_LEGS_TYPE     FT_UINT8
#define T7_EOBI_NO_LEGS_DISPLAY  BASE_CUSTOM
#define T7_EOBI_NO_LEGS_MASK     0x0
#define T7_EOBI_NO_LEGS_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_NO_LEGS_SIZE     1

static unsigned
parse_t7_eobi_no_legs(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_no_legs, tvb, offset, T7_EOBI_NO_LEGS_SIZE, T7_EOBI_NO_LEGS_ENCODING);

    return offset + T7_EOBI_NO_LEGS_SIZE;
}

/* No Md Entries */
#define T7_EOBI_NO_MD_ENTRIES_NAME     "No Md Entries"
#define T7_EOBI_NO_MD_ENTRIES_FIX      268
#define T7_EOBI_NO_MD_ENTRIES_FILTER   "t7.eobi.nomdentries"
#define T7_EOBI_NO_MD_ENTRIES_TYPE     FT_UINT8
#define T7_EOBI_NO_MD_ENTRIES_DISPLAY  BASE_CUSTOM
#define T7_EOBI_NO_MD_ENTRIES_MASK     0x0
#define T7_EOBI_NO_MD_ENTRIES_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_NO_MD_ENTRIES_SIZE     1

static unsigned
parse_t7_eobi_no_md_entries(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_no_md_entries, tvb, offset, T7_EOBI_NO_MD_ENTRIES_SIZE, T7_EOBI_NO_MD_ENTRIES_ENCODING);

    return offset + T7_EOBI_NO_MD_ENTRIES_SIZE;
}

/* No Related Sym */
#define T7_EOBI_NO_RELATED_SYM_NAME     "No Related Sym"
#define T7_EOBI_NO_RELATED_SYM_FIX      146
#define T7_EOBI_NO_RELATED_SYM_FILTER   "t7.eobi.norelatedsym"
#define T7_EOBI_NO_RELATED_SYM_TYPE     FT_UINT8
#define T7_EOBI_NO_RELATED_SYM_DISPLAY  BASE_CUSTOM
#define T7_EOBI_NO_RELATED_SYM_MASK     0x0
#define T7_EOBI_NO_RELATED_SYM_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_NO_RELATED_SYM_SIZE     1

static unsigned
parse_t7_eobi_no_related_sym(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_no_related_sym, tvb, offset, T7_EOBI_NO_RELATED_SYM_SIZE, T7_EOBI_NO_RELATED_SYM_ENCODING);

    return offset + T7_EOBI_NO_RELATED_SYM_SIZE;
}

/* Non Disclosed Trade Volume */
#define T7_EOBI_NON_DISCLOSED_TRADE_VOLUME_NAME     "Non Disclosed Trade Volume"
#define T7_EOBI_NON_DISCLOSED_TRADE_VOLUME_FIX      28873
#define T7_EOBI_NON_DISCLOSED_TRADE_VOLUME_FILTER   "t7.eobi.nondisclosedtradevolume"
#define T7_EOBI_NON_DISCLOSED_TRADE_VOLUME_TYPE     FT_INT64
#define T7_EOBI_NON_DISCLOSED_TRADE_VOLUME_DISPLAY  BASE_CUSTOM
#define T7_EOBI_NON_DISCLOSED_TRADE_VOLUME_MASK     0x0
#define T7_EOBI_NON_DISCLOSED_TRADE_VOLUME_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_NON_DISCLOSED_TRADE_VOLUME_SIZE     8

static unsigned
parse_t7_eobi_non_disclosed_trade_volume(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_non_disclosed_trade_volume, tvb, offset, T7_EOBI_NON_DISCLOSED_TRADE_VOLUME_SIZE, T7_EOBI_NON_DISCLOSED_TRADE_VOLUME_ENCODING);

    return offset + T7_EOBI_NON_DISCLOSED_TRADE_VOLUME_SIZE;
}

/* Number Of Buy Orders */
#define T7_EOBI_NUMBER_OF_BUY_ORDERS_NAME     "Number Of Buy Orders"
#define T7_EOBI_NUMBER_OF_BUY_ORDERS_FIX      2449
#define T7_EOBI_NUMBER_OF_BUY_ORDERS_FILTER   "t7.eobi.numberofbuyorders"
#define T7_EOBI_NUMBER_OF_BUY_ORDERS_TYPE     FT_UINT16
#define T7_EOBI_NUMBER_OF_BUY_ORDERS_DISPLAY  BASE_CUSTOM
#define T7_EOBI_NUMBER_OF_BUY_ORDERS_MASK     0x0
#define T7_EOBI_NUMBER_OF_BUY_ORDERS_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_NUMBER_OF_BUY_ORDERS_SIZE     2

static unsigned
parse_t7_eobi_number_of_buy_orders(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_number_of_buy_orders, tvb, offset, T7_EOBI_NUMBER_OF_BUY_ORDERS_SIZE, T7_EOBI_NUMBER_OF_BUY_ORDERS_ENCODING);

    return offset + T7_EOBI_NUMBER_OF_BUY_ORDERS_SIZE;
}

/* Number Of Buy Sides */
#define T7_EOBI_NUMBER_OF_BUY_SIDES_NAME     "Number Of Buy Sides"
#define T7_EOBI_NUMBER_OF_BUY_SIDES_FIX      28911
#define T7_EOBI_NUMBER_OF_BUY_SIDES_FILTER   "t7.eobi.numberofbuysides"
#define T7_EOBI_NUMBER_OF_BUY_SIDES_TYPE     FT_UINT16
#define T7_EOBI_NUMBER_OF_BUY_SIDES_DISPLAY  BASE_CUSTOM
#define T7_EOBI_NUMBER_OF_BUY_SIDES_MASK     0x0
#define T7_EOBI_NUMBER_OF_BUY_SIDES_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_NUMBER_OF_BUY_SIDES_SIZE     2

static unsigned
parse_t7_eobi_number_of_buy_sides(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_number_of_buy_sides, tvb, offset, T7_EOBI_NUMBER_OF_BUY_SIDES_SIZE, T7_EOBI_NUMBER_OF_BUY_SIDES_ENCODING);

    return offset + T7_EOBI_NUMBER_OF_BUY_SIDES_SIZE;
}

/* Number Of Sell Orders */
#define T7_EOBI_NUMBER_OF_SELL_ORDERS_NAME     "Number Of Sell Orders"
#define T7_EOBI_NUMBER_OF_SELL_ORDERS_FIX      2450
#define T7_EOBI_NUMBER_OF_SELL_ORDERS_FILTER   "t7.eobi.numberofsellorders"
#define T7_EOBI_NUMBER_OF_SELL_ORDERS_TYPE     FT_UINT16
#define T7_EOBI_NUMBER_OF_SELL_ORDERS_DISPLAY  BASE_CUSTOM
#define T7_EOBI_NUMBER_OF_SELL_ORDERS_MASK     0x0
#define T7_EOBI_NUMBER_OF_SELL_ORDERS_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_NUMBER_OF_SELL_ORDERS_SIZE     2

static unsigned
parse_t7_eobi_number_of_sell_orders(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_number_of_sell_orders, tvb, offset, T7_EOBI_NUMBER_OF_SELL_ORDERS_SIZE, T7_EOBI_NUMBER_OF_SELL_ORDERS_ENCODING);

    return offset + T7_EOBI_NUMBER_OF_SELL_ORDERS_SIZE;
}

/* Number Of Sell Sides */
#define T7_EOBI_NUMBER_OF_SELL_SIDES_NAME     "Number Of Sell Sides"
#define T7_EOBI_NUMBER_OF_SELL_SIDES_FIX      28912
#define T7_EOBI_NUMBER_OF_SELL_SIDES_FILTER   "t7.eobi.numberofsellsides"
#define T7_EOBI_NUMBER_OF_SELL_SIDES_TYPE     FT_UINT16
#define T7_EOBI_NUMBER_OF_SELL_SIDES_DISPLAY  BASE_CUSTOM
#define T7_EOBI_NUMBER_OF_SELL_SIDES_MASK     0x0
#define T7_EOBI_NUMBER_OF_SELL_SIDES_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_NUMBER_OF_SELL_SIDES_SIZE     2

static unsigned
parse_t7_eobi_number_of_sell_sides(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_number_of_sell_sides, tvb, offset, T7_EOBI_NUMBER_OF_SELL_SIDES_SIZE, T7_EOBI_NUMBER_OF_SELL_SIDES_ENCODING);

    return offset + T7_EOBI_NUMBER_OF_SELL_SIDES_SIZE;
}

/* Offer Ord Type */
#define T7_EOBI_OFFER_ORD_TYPE_NAME     "Offer Ord Type"
#define T7_EOBI_OFFER_ORD_TYPE_FIX      28785
#define T7_EOBI_OFFER_ORD_TYPE_FILTER   "t7.eobi.offerordtype"
#define T7_EOBI_OFFER_ORD_TYPE_TYPE     FT_UINT8
#define T7_EOBI_OFFER_ORD_TYPE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_OFFER_ORD_TYPE_MASK     0x0
#define T7_EOBI_OFFER_ORD_TYPE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_OFFER_ORD_TYPE_SIZE     1

static const value_string t7_eobi_offer_ord_type_vals[] = {
    { 1, "Market" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_offer_ord_type(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_offer_ord_type_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_offer_ord_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_offer_ord_type, tvb, offset, T7_EOBI_OFFER_ORD_TYPE_SIZE, T7_EOBI_OFFER_ORD_TYPE_ENCODING);

    return offset + T7_EOBI_OFFER_ORD_TYPE_SIZE;
}

/* Offer Px */
#define T7_EOBI_OFFER_PX_NAME     "Offer Px"
#define T7_EOBI_OFFER_PX_FIX      133
#define T7_EOBI_OFFER_PX_FILTER   "t7.eobi.offerpx"
#define T7_EOBI_OFFER_PX_TYPE     FT_INT64
#define T7_EOBI_OFFER_PX_DISPLAY  BASE_CUSTOM
#define T7_EOBI_OFFER_PX_MASK     0x0
#define T7_EOBI_OFFER_PX_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_OFFER_PX_SIZE     8

static unsigned
parse_t7_eobi_offer_px(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_offer_px, tvb, offset, T7_EOBI_OFFER_PX_SIZE, T7_EOBI_OFFER_PX_ENCODING);

    return offset + T7_EOBI_OFFER_PX_SIZE;
}

/* Offer Size */
#define T7_EOBI_OFFER_SIZE_NAME     "Offer Size"
#define T7_EOBI_OFFER_SIZE_FIX      135
#define T7_EOBI_OFFER_SIZE_FILTER   "t7.eobi.offersize"
#define T7_EOBI_OFFER_SIZE_TYPE     FT_INT64
#define T7_EOBI_OFFER_SIZE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_OFFER_SIZE_MASK     0x0
#define T7_EOBI_OFFER_SIZE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_OFFER_SIZE_SIZE     8

static unsigned
parse_t7_eobi_offer_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_offer_size, tvb, offset, T7_EOBI_OFFER_SIZE_SIZE, T7_EOBI_OFFER_SIZE_ENCODING);

    return offset + T7_EOBI_OFFER_SIZE_SIZE;
}

/* Offer Size V61 */
#define T7_EOBI_OFFER_SIZE_V61_NAME     "Offer Size"
#define T7_EOBI_OFFER_SIZE_V61_FIX      135
#define T7_EOBI_OFFER_SIZE_V61_FILTER   "t7.eobi.offersize"
#define T7_EOBI_OFFER_SIZE_V61_TYPE     FT_INT32
#define T7_EOBI_OFFER_SIZE_V61_DISPLAY  BASE_CUSTOM
#define T7_EOBI_OFFER_SIZE_V61_MASK     0x0
#define T7_EOBI_OFFER_SIZE_V61_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_OFFER_SIZE_V61_SIZE     4

static unsigned
parse_t7_eobi_offer_size_v61(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_offer_size_v61, tvb, offset, T7_EOBI_OFFER_SIZE_V61_SIZE, T7_EOBI_OFFER_SIZE_V61_ENCODING);

    return offset + T7_EOBI_OFFER_SIZE_V61_SIZE;
}

/* Opt Attribute */
#define T7_EOBI_OPT_ATTRIBUTE_NAME     "Opt Attribute"
#define T7_EOBI_OPT_ATTRIBUTE_FIX      206
#define T7_EOBI_OPT_ATTRIBUTE_FILTER   "t7.eobi.optattribute"
#define T7_EOBI_OPT_ATTRIBUTE_TYPE     FT_UINT32
#define T7_EOBI_OPT_ATTRIBUTE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_OPT_ATTRIBUTE_MASK     0x0
#define T7_EOBI_OPT_ATTRIBUTE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_OPT_ATTRIBUTE_SIZE     4

static unsigned
parse_t7_eobi_opt_attribute(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_opt_attribute, tvb, offset, T7_EOBI_OPT_ATTRIBUTE_SIZE, T7_EOBI_OPT_ATTRIBUTE_ENCODING);

    return offset + T7_EOBI_OPT_ATTRIBUTE_SIZE;
}

/* Ord Type */
#define T7_EOBI_ORD_TYPE_NAME     "Ord Type"
#define T7_EOBI_ORD_TYPE_FIX      40
#define T7_EOBI_ORD_TYPE_FILTER   "t7.eobi.ordtype"
#define T7_EOBI_ORD_TYPE_TYPE     FT_UINT8
#define T7_EOBI_ORD_TYPE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_ORD_TYPE_MASK     0x0
#define T7_EOBI_ORD_TYPE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_ORD_TYPE_SIZE     1

static const value_string t7_eobi_ord_type_vals[] = {
    { 1, "Market" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_ord_type(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_ord_type_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_ord_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_ord_type, tvb, offset, T7_EOBI_ORD_TYPE_SIZE, T7_EOBI_ORD_TYPE_ENCODING);

    return offset + T7_EOBI_ORD_TYPE_SIZE;
}

/* Pad1 */
#define T7_EOBI_PAD_1_NAME     "Pad1"
#define T7_EOBI_PAD_1_FIX      25016
#define T7_EOBI_PAD_1_FILTER   "t7.eobi.pad1"
#define T7_EOBI_PAD_1_TYPE     FT_BYTES
#define T7_EOBI_PAD_1_DISPLAY  BASE_NONE
#define T7_EOBI_PAD_1_MASK     0x0
#define T7_EOBI_PAD_1_ENCODING ENC_NA
#define T7_EOBI_PAD_1_SIZE     1

/* Pad2 */
#define T7_EOBI_PAD_2_NAME     "Pad2"
#define T7_EOBI_PAD_2_FIX      25017
#define T7_EOBI_PAD_2_FILTER   "t7.eobi.pad2"
#define T7_EOBI_PAD_2_TYPE     FT_BYTES
#define T7_EOBI_PAD_2_DISPLAY  BASE_NONE
#define T7_EOBI_PAD_2_MASK     0x0
#define T7_EOBI_PAD_2_ENCODING ENC_NA
#define T7_EOBI_PAD_2_SIZE     2

/* Pad3 */
#define T7_EOBI_PAD_3_NAME     "Pad3"
#define T7_EOBI_PAD_3_FIX      25018
#define T7_EOBI_PAD_3_FILTER   "t7.eobi.pad3"
#define T7_EOBI_PAD_3_TYPE     FT_BYTES
#define T7_EOBI_PAD_3_DISPLAY  BASE_NONE
#define T7_EOBI_PAD_3_MASK     0x0
#define T7_EOBI_PAD_3_ENCODING ENC_NA
#define T7_EOBI_PAD_3_SIZE     3

/* Pad4 */
#define T7_EOBI_PAD_4_NAME     "Pad4"
#define T7_EOBI_PAD_4_FIX      25019
#define T7_EOBI_PAD_4_FILTER   "t7.eobi.pad4"
#define T7_EOBI_PAD_4_TYPE     FT_BYTES
#define T7_EOBI_PAD_4_DISPLAY  BASE_NONE
#define T7_EOBI_PAD_4_MASK     0x0
#define T7_EOBI_PAD_4_ENCODING ENC_NA
#define T7_EOBI_PAD_4_SIZE     4

/* Pad5 */
#define T7_EOBI_PAD_5_NAME     "Pad5"
#define T7_EOBI_PAD_5_FIX      25020
#define T7_EOBI_PAD_5_FILTER   "t7.eobi.pad5"
#define T7_EOBI_PAD_5_TYPE     FT_BYTES
#define T7_EOBI_PAD_5_DISPLAY  BASE_NONE
#define T7_EOBI_PAD_5_MASK     0x0
#define T7_EOBI_PAD_5_ENCODING ENC_NA
#define T7_EOBI_PAD_5_SIZE     5

/* Pad6 */
#define T7_EOBI_PAD_6_NAME     "Pad6"
#define T7_EOBI_PAD_6_FIX      25021
#define T7_EOBI_PAD_6_FILTER   "t7.eobi.pad6"
#define T7_EOBI_PAD_6_TYPE     FT_BYTES
#define T7_EOBI_PAD_6_DISPLAY  BASE_NONE
#define T7_EOBI_PAD_6_MASK     0x0
#define T7_EOBI_PAD_6_ENCODING ENC_NA
#define T7_EOBI_PAD_6_SIZE     6

/* Pad7 */
#define T7_EOBI_PAD_7_NAME     "Pad7"
#define T7_EOBI_PAD_7_FIX      25022
#define T7_EOBI_PAD_7_FILTER   "t7.eobi.pad7"
#define T7_EOBI_PAD_7_TYPE     FT_BYTES
#define T7_EOBI_PAD_7_DISPLAY  BASE_NONE
#define T7_EOBI_PAD_7_MASK     0x0
#define T7_EOBI_PAD_7_ENCODING ENC_NA
#define T7_EOBI_PAD_7_SIZE     7

/* Partition Id */
#define T7_EOBI_PARTITION_ID_NAME        "Partition Id"
#define T7_EOBI_PARTITION_ID_DESCRIPTION "Partition identifier within the market segment"
#define T7_EOBI_PARTITION_ID_FIX         5948
#define T7_EOBI_PARTITION_ID_FILTER      "t7.eobi.partitionid"
#define T7_EOBI_PARTITION_ID_TYPE        FT_UINT8
#define T7_EOBI_PARTITION_ID_DISPLAY     BASE_CUSTOM
#define T7_EOBI_PARTITION_ID_MASK        0x0
#define T7_EOBI_PARTITION_ID_ENCODING    ENC_LITTLE_ENDIAN
#define T7_EOBI_PARTITION_ID_SIZE        1

static unsigned
parse_t7_eobi_partition_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_partition_id, tvb, offset, T7_EOBI_PARTITION_ID_SIZE, T7_EOBI_PARTITION_ID_ENCODING);

    return offset + T7_EOBI_PARTITION_ID_SIZE;
}

/* Potential Security Trading Event */
#define T7_EOBI_POTENTIAL_SECURITY_TRADING_EVENT_NAME     "Potential Security Trading Event"
#define T7_EOBI_POTENTIAL_SECURITY_TRADING_EVENT_FIX      28872
#define T7_EOBI_POTENTIAL_SECURITY_TRADING_EVENT_FILTER   "t7.eobi.potentialsecuritytradingevent"
#define T7_EOBI_POTENTIAL_SECURITY_TRADING_EVENT_TYPE     FT_UINT8
#define T7_EOBI_POTENTIAL_SECURITY_TRADING_EVENT_DISPLAY  BASE_CUSTOM
#define T7_EOBI_POTENTIAL_SECURITY_TRADING_EVENT_MASK     0x0
#define T7_EOBI_POTENTIAL_SECURITY_TRADING_EVENT_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_POTENTIAL_SECURITY_TRADING_EVENT_SIZE     1

static const value_string t7_eobi_potential_security_trading_event_vals[] = {
    { 0, "None" },
    { 10, "Price Volatility Auction Is Extended" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_potential_security_trading_event(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_potential_security_trading_event_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_potential_security_trading_event(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_potential_security_trading_event, tvb, offset, T7_EOBI_POTENTIAL_SECURITY_TRADING_EVENT_SIZE, T7_EOBI_POTENTIAL_SECURITY_TRADING_EVENT_ENCODING);

    return offset + T7_EOBI_POTENTIAL_SECURITY_TRADING_EVENT_SIZE;
}

/* Prev Display Qty */
#define T7_EOBI_PREV_DISPLAY_QTY_NAME     "Prev Display Qty"
#define T7_EOBI_PREV_DISPLAY_QTY_FIX      28867
#define T7_EOBI_PREV_DISPLAY_QTY_FILTER   "t7.eobi.prevdisplayqty"
#define T7_EOBI_PREV_DISPLAY_QTY_TYPE     FT_INT64
#define T7_EOBI_PREV_DISPLAY_QTY_DISPLAY  BASE_CUSTOM
#define T7_EOBI_PREV_DISPLAY_QTY_MASK     0x0
#define T7_EOBI_PREV_DISPLAY_QTY_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_PREV_DISPLAY_QTY_SIZE     8

static unsigned
parse_t7_eobi_prev_display_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_prev_display_qty, tvb, offset, T7_EOBI_PREV_DISPLAY_QTY_SIZE, T7_EOBI_PREV_DISPLAY_QTY_ENCODING);

    return offset + T7_EOBI_PREV_DISPLAY_QTY_SIZE;
}

/* Prev Display Qty V61 */
#define T7_EOBI_PREV_DISPLAY_QTY_V61_NAME     "Prev Display Qty"
#define T7_EOBI_PREV_DISPLAY_QTY_V61_FIX      28867
#define T7_EOBI_PREV_DISPLAY_QTY_V61_FILTER   "t7.eobi.prevdisplayqty"
#define T7_EOBI_PREV_DISPLAY_QTY_V61_TYPE     FT_INT32
#define T7_EOBI_PREV_DISPLAY_QTY_V61_DISPLAY  BASE_CUSTOM
#define T7_EOBI_PREV_DISPLAY_QTY_V61_MASK     0x0
#define T7_EOBI_PREV_DISPLAY_QTY_V61_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_PREV_DISPLAY_QTY_V61_SIZE     4

static unsigned
parse_t7_eobi_prev_display_qty_v61(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_prev_display_qty_v61, tvb, offset, T7_EOBI_PREV_DISPLAY_QTY_V61_SIZE, T7_EOBI_PREV_DISPLAY_QTY_V61_ENCODING);

    return offset + T7_EOBI_PREV_DISPLAY_QTY_V61_SIZE;
}

/* Prev Price */
#define T7_EOBI_PREV_PRICE_NAME     "Prev Price"
#define T7_EOBI_PREV_PRICE_FIX      28855
#define T7_EOBI_PREV_PRICE_FILTER   "t7.eobi.prevprice"
#define T7_EOBI_PREV_PRICE_TYPE     FT_INT64
#define T7_EOBI_PREV_PRICE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_PREV_PRICE_MASK     0x0
#define T7_EOBI_PREV_PRICE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_PREV_PRICE_SIZE     8

static unsigned
parse_t7_eobi_prev_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_prev_price, tvb, offset, T7_EOBI_PREV_PRICE_SIZE, T7_EOBI_PREV_PRICE_ENCODING);

    return offset + T7_EOBI_PREV_PRICE_SIZE;
}

/* Prev Price Hhi Indicator */
#define T7_EOBI_PREV_PRICE_HHI_INDICATOR_NAME     "Prev Price Hhi Indicator"
#define T7_EOBI_PREV_PRICE_HHI_INDICATOR_FIX      25231
#define T7_EOBI_PREV_PRICE_HHI_INDICATOR_FILTER   "t7.eobi.prevpricehhiindicator"
#define T7_EOBI_PREV_PRICE_HHI_INDICATOR_TYPE     FT_INT8
#define T7_EOBI_PREV_PRICE_HHI_INDICATOR_DISPLAY  BASE_CUSTOM
#define T7_EOBI_PREV_PRICE_HHI_INDICATOR_MASK     0x0
#define T7_EOBI_PREV_PRICE_HHI_INDICATOR_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_PREV_PRICE_HHI_INDICATOR_SIZE     1

static const value_string t7_eobi_prev_price_hhi_indicator_vals[] = {
    { -1, "No Update" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_prev_price_hhi_indicator(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0x80) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_prev_price_hhi_indicator_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_prev_price_hhi_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_prev_price_hhi_indicator, tvb, offset, T7_EOBI_PREV_PRICE_HHI_INDICATOR_SIZE, T7_EOBI_PREV_PRICE_HHI_INDICATOR_ENCODING);

    return offset + T7_EOBI_PREV_PRICE_HHI_INDICATOR_SIZE;
}

/* Price */
#define T7_EOBI_PRICE_NAME     "Price"
#define T7_EOBI_PRICE_FIX      44
#define T7_EOBI_PRICE_FILTER   "t7.eobi.price"
#define T7_EOBI_PRICE_TYPE     FT_INT64
#define T7_EOBI_PRICE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_PRICE_MASK     0x0
#define T7_EOBI_PRICE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_PRICE_SIZE     8

static unsigned
parse_t7_eobi_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_price, tvb, offset, T7_EOBI_PRICE_SIZE, T7_EOBI_PRICE_ENCODING);

    return offset + T7_EOBI_PRICE_SIZE;
}

/* Product Complex */
#define T7_EOBI_PRODUCT_COMPLEX_NAME     "Product Complex"
#define T7_EOBI_PRODUCT_COMPLEX_FIX      1227
#define T7_EOBI_PRODUCT_COMPLEX_FILTER   "t7.eobi.productcomplex"
#define T7_EOBI_PRODUCT_COMPLEX_TYPE     FT_UINT8
#define T7_EOBI_PRODUCT_COMPLEX_DISPLAY  BASE_CUSTOM
#define T7_EOBI_PRODUCT_COMPLEX_MASK     0x0
#define T7_EOBI_PRODUCT_COMPLEX_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_PRODUCT_COMPLEX_SIZE     1

static const value_string t7_eobi_product_complex_vals[] = {
    { 1, "Simple Instrument" },
    { 2, "Standard Option Strategy" },
    { 3, "Non Standard Option Strategy" },
    { 4, "Volatility Strategy" },
    { 5, "Futures Spread" },
    { 6, "Inter Product Spread" },
    { 7, "Standard Futures Strategy" },
    { 8, "Pack And Bundle" },
    { 9, "Strip" },
    { 10, "Flexible Instrument" },
    { 11, "Commodity Strip" },
    { 12, "Scaled Simple Instrument" },
    { 13, "Non Standard Volatility Strategy" },
    { 14, "Total Return Future Strategy" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_product_complex(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_product_complex_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_product_complex(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_product_complex, tvb, offset, T7_EOBI_PRODUCT_COMPLEX_SIZE, T7_EOBI_PRODUCT_COMPLEX_ENCODING);

    return offset + T7_EOBI_PRODUCT_COMPLEX_SIZE;
}

/* Put Or Call */
#define T7_EOBI_PUT_OR_CALL_NAME     "Put Or Call"
#define T7_EOBI_PUT_OR_CALL_FIX      201
#define T7_EOBI_PUT_OR_CALL_FILTER   "t7.eobi.putorcall"
#define T7_EOBI_PUT_OR_CALL_TYPE     FT_UINT8
#define T7_EOBI_PUT_OR_CALL_DISPLAY  BASE_CUSTOM
#define T7_EOBI_PUT_OR_CALL_MASK     0x0
#define T7_EOBI_PUT_OR_CALL_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_PUT_OR_CALL_SIZE     1

static const value_string t7_eobi_put_or_call_vals[] = {
    { 0, "Put" },
    { 1, "Call" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_put_or_call(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_put_or_call_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_put_or_call(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_put_or_call, tvb, offset, T7_EOBI_PUT_OR_CALL_SIZE, T7_EOBI_PUT_OR_CALL_ENCODING);

    return offset + T7_EOBI_PUT_OR_CALL_SIZE;
}

/* Quantity Scaling Factor */
#define T7_EOBI_QUANTITY_SCALING_FACTOR_NAME     "Quantity Scaling Factor"
#define T7_EOBI_QUANTITY_SCALING_FACTOR_FIX      28907
#define T7_EOBI_QUANTITY_SCALING_FACTOR_FILTER   "t7.eobi.quantityscalingfactor"
#define T7_EOBI_QUANTITY_SCALING_FACTOR_TYPE     FT_UINT16
#define T7_EOBI_QUANTITY_SCALING_FACTOR_DISPLAY  BASE_CUSTOM
#define T7_EOBI_QUANTITY_SCALING_FACTOR_MASK     0x0
#define T7_EOBI_QUANTITY_SCALING_FACTOR_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_QUANTITY_SCALING_FACTOR_SIZE     2

static unsigned
parse_t7_eobi_quantity_scaling_factor(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_quantity_scaling_factor, tvb, offset, T7_EOBI_QUANTITY_SCALING_FACTOR_SIZE, T7_EOBI_QUANTITY_SCALING_FACTOR_ENCODING);

    return offset + T7_EOBI_QUANTITY_SCALING_FACTOR_SIZE;
}

/* Related Price */
#define T7_EOBI_RELATED_PRICE_NAME     "Related Price"
#define T7_EOBI_RELATED_PRICE_FIX      30810
#define T7_EOBI_RELATED_PRICE_FILTER   "t7.eobi.relatedprice"
#define T7_EOBI_RELATED_PRICE_TYPE     FT_INT64
#define T7_EOBI_RELATED_PRICE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_RELATED_PRICE_MASK     0x0
#define T7_EOBI_RELATED_PRICE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_RELATED_PRICE_SIZE     8

static unsigned
parse_t7_eobi_related_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_related_price, tvb, offset, T7_EOBI_RELATED_PRICE_SIZE, T7_EOBI_RELATED_PRICE_ENCODING);

    return offset + T7_EOBI_RELATED_PRICE_SIZE;
}

/* Related Price Type */
#define T7_EOBI_RELATED_PRICE_TYPE_NAME     "Related Price Type"
#define T7_EOBI_RELATED_PRICE_TYPE_FIX      30419
#define T7_EOBI_RELATED_PRICE_TYPE_FILTER   "t7.eobi.relatedpricetype"
#define T7_EOBI_RELATED_PRICE_TYPE_TYPE     FT_UINT8
#define T7_EOBI_RELATED_PRICE_TYPE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_RELATED_PRICE_TYPE_MASK     0x0
#define T7_EOBI_RELATED_PRICE_TYPE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_RELATED_PRICE_TYPE_SIZE     1

static const value_string t7_eobi_related_price_type_vals[] = {
    { 1, "Basis" },
    { 2, "Custom Underlying Price" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_related_price_type(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_related_price_type_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_related_price_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_related_price_type, tvb, offset, T7_EOBI_RELATED_PRICE_TYPE_SIZE, T7_EOBI_RELATED_PRICE_TYPE_ENCODING);

    return offset + T7_EOBI_RELATED_PRICE_TYPE_SIZE;
}

/* Related Security Id */
#define T7_EOBI_RELATED_SECURITY_ID_NAME     "Related Security Id"
#define T7_EOBI_RELATED_SECURITY_ID_FIX      1650
#define T7_EOBI_RELATED_SECURITY_ID_FILTER   "t7.eobi.relatedsecurityid"
#define T7_EOBI_RELATED_SECURITY_ID_TYPE     FT_INT64
#define T7_EOBI_RELATED_SECURITY_ID_DISPLAY  BASE_CUSTOM
#define T7_EOBI_RELATED_SECURITY_ID_MASK     0x0
#define T7_EOBI_RELATED_SECURITY_ID_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_RELATED_SECURITY_ID_SIZE     8

static unsigned
parse_t7_eobi_related_security_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_related_security_id, tvb, offset, T7_EOBI_RELATED_SECURITY_ID_SIZE, T7_EOBI_RELATED_SECURITY_ID_ENCODING);

    return offset + T7_EOBI_RELATED_SECURITY_ID_SIZE;
}

/* Request Time */
#define T7_EOBI_REQUEST_TIME_NAME     "Request Time"
#define T7_EOBI_REQUEST_TIME_FIX      5979
#define T7_EOBI_REQUEST_TIME_FILTER   "t7.eobi.requesttime"
#define T7_EOBI_REQUEST_TIME_TYPE     FT_ABSOLUTE_TIME
#define T7_EOBI_REQUEST_TIME_DISPLAY  ABSOLUTE_TIME_UTC
#define T7_EOBI_REQUEST_TIME_MASK     0x0
#define T7_EOBI_REQUEST_TIME_ENCODING ENC_TIME_NSECS | ENC_LITTLE_ENDIAN
#define T7_EOBI_REQUEST_TIME_SIZE     8

static unsigned
parse_t7_eobi_request_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if ((int64_t)tvb_get_letoh64(tvb, offset) == 0xFFFFFFFFFFFFFFFF) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_t7_eobi_request_time, tvb, offset, T7_EOBI_REQUEST_TIME_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_t7_eobi_request_time, tvb, offset, T7_EOBI_REQUEST_TIME_SIZE, T7_EOBI_REQUEST_TIME_ENCODING);
    }

    return offset + T7_EOBI_REQUEST_TIME_SIZE;
}

/* Resting Cxl Qty */
#define T7_EOBI_RESTING_CXL_QTY_NAME     "Resting Cxl Qty"
#define T7_EOBI_RESTING_CXL_QTY_FIX      28869
#define T7_EOBI_RESTING_CXL_QTY_FILTER   "t7.eobi.restingcxlqty"
#define T7_EOBI_RESTING_CXL_QTY_TYPE     FT_INT64
#define T7_EOBI_RESTING_CXL_QTY_DISPLAY  BASE_CUSTOM
#define T7_EOBI_RESTING_CXL_QTY_MASK     0x0
#define T7_EOBI_RESTING_CXL_QTY_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_RESTING_CXL_QTY_SIZE     8

static unsigned
parse_t7_eobi_resting_cxl_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_resting_cxl_qty, tvb, offset, T7_EOBI_RESTING_CXL_QTY_SIZE, T7_EOBI_RESTING_CXL_QTY_ENCODING);

    return offset + T7_EOBI_RESTING_CXL_QTY_SIZE;
}

/* Resting Cxl Qty V61 */
#define T7_EOBI_RESTING_CXL_QTY_V61_NAME     "Resting Cxl Qty"
#define T7_EOBI_RESTING_CXL_QTY_V61_FIX      28869
#define T7_EOBI_RESTING_CXL_QTY_V61_FILTER   "t7.eobi.restingcxlqty"
#define T7_EOBI_RESTING_CXL_QTY_V61_TYPE     FT_INT32
#define T7_EOBI_RESTING_CXL_QTY_V61_DISPLAY  BASE_CUSTOM
#define T7_EOBI_RESTING_CXL_QTY_V61_MASK     0x0
#define T7_EOBI_RESTING_CXL_QTY_V61_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_RESTING_CXL_QTY_V61_SIZE     4

static unsigned
parse_t7_eobi_resting_cxl_qty_v61(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_resting_cxl_qty_v61, tvb, offset, T7_EOBI_RESTING_CXL_QTY_V61_SIZE, T7_EOBI_RESTING_CXL_QTY_V61_ENCODING);

    return offset + T7_EOBI_RESTING_CXL_QTY_V61_SIZE;
}

/* Resting Hidden Qty */
#define T7_EOBI_RESTING_HIDDEN_QTY_NAME     "Resting Hidden Qty"
#define T7_EOBI_RESTING_HIDDEN_QTY_FIX      28868
#define T7_EOBI_RESTING_HIDDEN_QTY_FILTER   "t7.eobi.restinghiddenqty"
#define T7_EOBI_RESTING_HIDDEN_QTY_TYPE     FT_INT64
#define T7_EOBI_RESTING_HIDDEN_QTY_DISPLAY  BASE_CUSTOM
#define T7_EOBI_RESTING_HIDDEN_QTY_MASK     0x0
#define T7_EOBI_RESTING_HIDDEN_QTY_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_RESTING_HIDDEN_QTY_SIZE     8

static unsigned
parse_t7_eobi_resting_hidden_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_resting_hidden_qty, tvb, offset, T7_EOBI_RESTING_HIDDEN_QTY_SIZE, T7_EOBI_RESTING_HIDDEN_QTY_ENCODING);

    return offset + T7_EOBI_RESTING_HIDDEN_QTY_SIZE;
}

/* Resting Hidden Qty V70 */
#define T7_EOBI_RESTING_HIDDEN_QTY_V70_NAME     "Resting Hidden Qty"
#define T7_EOBI_RESTING_HIDDEN_QTY_V70_FIX      28868
#define T7_EOBI_RESTING_HIDDEN_QTY_V70_FILTER   "t7.eobi.restinghiddenqty"
#define T7_EOBI_RESTING_HIDDEN_QTY_V70_TYPE     FT_INT64
#define T7_EOBI_RESTING_HIDDEN_QTY_V70_DISPLAY  BASE_CUSTOM
#define T7_EOBI_RESTING_HIDDEN_QTY_V70_MASK     0x0
#define T7_EOBI_RESTING_HIDDEN_QTY_V70_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_RESTING_HIDDEN_QTY_V70_SIZE     8

static unsigned
parse_t7_eobi_resting_hidden_qty_v70(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_resting_hidden_qty_v70, tvb, offset, T7_EOBI_RESTING_HIDDEN_QTY_V70_SIZE, T7_EOBI_RESTING_HIDDEN_QTY_V70_ENCODING);

    return offset + T7_EOBI_RESTING_HIDDEN_QTY_V70_SIZE;
}

/* Resting Hidden Qty V61 */
#define T7_EOBI_RESTING_HIDDEN_QTY_V61_NAME     "Resting Hidden Qty"
#define T7_EOBI_RESTING_HIDDEN_QTY_V61_FIX      28868
#define T7_EOBI_RESTING_HIDDEN_QTY_V61_FILTER   "t7.eobi.restinghiddenqty"
#define T7_EOBI_RESTING_HIDDEN_QTY_V61_TYPE     FT_INT32
#define T7_EOBI_RESTING_HIDDEN_QTY_V61_DISPLAY  BASE_CUSTOM
#define T7_EOBI_RESTING_HIDDEN_QTY_V61_MASK     0x0
#define T7_EOBI_RESTING_HIDDEN_QTY_V61_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_RESTING_HIDDEN_QTY_V61_SIZE     4

static unsigned
parse_t7_eobi_resting_hidden_qty_v61(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_resting_hidden_qty_v61, tvb, offset, T7_EOBI_RESTING_HIDDEN_QTY_V61_SIZE, T7_EOBI_RESTING_HIDDEN_QTY_V61_ENCODING);

    return offset + T7_EOBI_RESTING_HIDDEN_QTY_V61_SIZE;
}

/* Security Desc */
#define T7_EOBI_SECURITY_DESC_NAME     "Security Desc"
#define T7_EOBI_SECURITY_DESC_FIX      107
#define T7_EOBI_SECURITY_DESC_FILTER   "t7.eobi.securitydesc"
#define T7_EOBI_SECURITY_DESC_TYPE     FT_STRING
#define T7_EOBI_SECURITY_DESC_DISPLAY  BASE_NONE
#define T7_EOBI_SECURITY_DESC_MASK     0x0
#define T7_EOBI_SECURITY_DESC_ENCODING ENC_ASCII
#define T7_EOBI_SECURITY_DESC_SIZE     40

static unsigned
parse_t7_eobi_security_desc(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when its first byte is a null character */
    if (tvb_get_uint8(tvb, offset) == 0x00) {
        proto_tree_add_string_format_value(tree, hf_t7_eobi_security_desc, tvb, offset, T7_EOBI_SECURITY_DESC_SIZE, "", "%s", "No Value");

        return offset + T7_EOBI_SECURITY_DESC_SIZE;
    }

    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, T7_EOBI_SECURITY_DESC_SIZE, T7_EOBI_SECURITY_DESC_ENCODING);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_t7_eobi_security_desc, tvb, offset, T7_EOBI_SECURITY_DESC_SIZE, text);

    return offset + T7_EOBI_SECURITY_DESC_SIZE;
}

/* Security Id */
#define T7_EOBI_SECURITY_ID_NAME        "Security Id"
#define T7_EOBI_SECURITY_ID_DESCRIPTION "Unique instrument identifier"
#define T7_EOBI_SECURITY_ID_FIX         48
#define T7_EOBI_SECURITY_ID_FILTER      "t7.eobi.securityid"
#define T7_EOBI_SECURITY_ID_TYPE        FT_INT64
#define T7_EOBI_SECURITY_ID_DISPLAY     BASE_CUSTOM
#define T7_EOBI_SECURITY_ID_MASK        0x0
#define T7_EOBI_SECURITY_ID_ENCODING    ENC_LITTLE_ENDIAN
#define T7_EOBI_SECURITY_ID_SIZE        8

static unsigned
parse_t7_eobi_security_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_security_id, tvb, offset, T7_EOBI_SECURITY_ID_SIZE, T7_EOBI_SECURITY_ID_ENCODING);

    return offset + T7_EOBI_SECURITY_ID_SIZE;
}

/* Security Mass Status */
#define T7_EOBI_SECURITY_MASS_STATUS_NAME     "Security Mass Status"
#define T7_EOBI_SECURITY_MASS_STATUS_FIX      30965
#define T7_EOBI_SECURITY_MASS_STATUS_FILTER   "t7.eobi.securitymassstatus"
#define T7_EOBI_SECURITY_MASS_STATUS_TYPE     FT_UINT8
#define T7_EOBI_SECURITY_MASS_STATUS_DISPLAY  BASE_CUSTOM
#define T7_EOBI_SECURITY_MASS_STATUS_MASK     0x0
#define T7_EOBI_SECURITY_MASS_STATUS_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_SECURITY_MASS_STATUS_SIZE     1

static const value_string t7_eobi_security_mass_status_vals[] = {
    { 1, "Active" },
    { 2, "Inactive" },
    { 4, "Expired" },
    { 6, "Knocked Out" },
    { 7, "Knock Out Revoked" },
    { 9, "Suspended" },
    { 11, "Pending Deletion" },
    { 12, "Knocked Out And Suspended" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_security_mass_status(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_security_mass_status_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_security_mass_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_security_mass_status, tvb, offset, T7_EOBI_SECURITY_MASS_STATUS_SIZE, T7_EOBI_SECURITY_MASS_STATUS_ENCODING);

    return offset + T7_EOBI_SECURITY_MASS_STATUS_SIZE;
}

/* Security Mass Trading Event */
#define T7_EOBI_SECURITY_MASS_TRADING_EVENT_NAME     "Security Mass Trading Event"
#define T7_EOBI_SECURITY_MASS_TRADING_EVENT_FIX      1680
#define T7_EOBI_SECURITY_MASS_TRADING_EVENT_FILTER   "t7.eobi.securitymasstradingevent"
#define T7_EOBI_SECURITY_MASS_TRADING_EVENT_TYPE     FT_UINT8
#define T7_EOBI_SECURITY_MASS_TRADING_EVENT_DISPLAY  BASE_CUSTOM
#define T7_EOBI_SECURITY_MASS_TRADING_EVENT_MASK     0x0
#define T7_EOBI_SECURITY_MASS_TRADING_EVENT_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_SECURITY_MASS_TRADING_EVENT_SIZE     1

static const value_string t7_eobi_security_mass_trading_event_vals[] = {
    { 10, "Price Volatility Auction Is Extended" },
    { 11, "Price Volatility Auction Is Extended Again" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_security_mass_trading_event(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_security_mass_trading_event_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_security_mass_trading_event(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_security_mass_trading_event, tvb, offset, T7_EOBI_SECURITY_MASS_TRADING_EVENT_SIZE, T7_EOBI_SECURITY_MASS_TRADING_EVENT_ENCODING);

    return offset + T7_EOBI_SECURITY_MASS_TRADING_EVENT_SIZE;
}

/* Security Mass Trading Status */
#define T7_EOBI_SECURITY_MASS_TRADING_STATUS_NAME     "Security Mass Trading Status"
#define T7_EOBI_SECURITY_MASS_TRADING_STATUS_FIX      1679
#define T7_EOBI_SECURITY_MASS_TRADING_STATUS_FILTER   "t7.eobi.securitymasstradingstatus"
#define T7_EOBI_SECURITY_MASS_TRADING_STATUS_TYPE     FT_UINT8
#define T7_EOBI_SECURITY_MASS_TRADING_STATUS_DISPLAY  BASE_CUSTOM
#define T7_EOBI_SECURITY_MASS_TRADING_STATUS_MASK     0x0
#define T7_EOBI_SECURITY_MASS_TRADING_STATUS_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_SECURITY_MASS_TRADING_STATUS_SIZE     1

static const value_string t7_eobi_security_mass_trading_status_vals[] = {
    { 2, "Trading Halt" },
    { 7, "Market Imbalance Buy" },
    { 8, "Market Imbalance Sell" },
    { 200, "Closed" },
    { 201, "Restricted" },
    { 202, "Book" },
    { 203, "Continuous" },
    { 204, "Opening Auction" },
    { 205, "Opening Auction Freeze" },
    { 206, "Intraday Auction" },
    { 207, "Intraday Auction Freeze" },
    { 208, "Circuit Breaker Auction" },
    { 209, "Circuit Breaker Auction Freeze" },
    { 210, "Closing Auction" },
    { 211, "Closing Auction Freeze" },
    { 212, "Ipo Auction" },
    { 213, "Ipo Auction Freeze" },
    { 214, "Pre Call" },
    { 215, "Call" },
    { 216, "Freeze" },
    { 217, "Trade At Close" },
    { 218, "Retail Pre Call" },
    { 219, "Retail Call" },
    { 220, "Circuit Breaker Auction Triggered By Static Limit Breach" },
    { 221, "Circuit Breaker Auction Triggered By Static Limit Breach Freeze" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_security_mass_trading_status(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_security_mass_trading_status_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_security_mass_trading_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_security_mass_trading_status, tvb, offset, T7_EOBI_SECURITY_MASS_TRADING_STATUS_SIZE, T7_EOBI_SECURITY_MASS_TRADING_STATUS_ENCODING);

    return offset + T7_EOBI_SECURITY_MASS_TRADING_STATUS_SIZE;
}

/* Security Reference Data Supplement */
#define T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_NAME     "Security Reference Data Supplement"
#define T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_FIX      2962
#define T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_FILTER   "t7.eobi.securityreferencedatasupplement"
#define T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_TYPE     FT_UINT32
#define T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_DISPLAY  BASE_DEC
#define T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_MASK     0x0
#define T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_SIZE     4

static unsigned
parse_t7_eobi_security_reference_data_supplement(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    uint64_t value = tvb_get_letohl(tvb, offset);

    if (value == 0xFFFFFFFF) {
        proto_tree_add_uint_format_value(tree, hf_t7_eobi_security_reference_data_supplement, tvb, offset, T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_SIZE, (uint32_t)value, "%s", "No Value");

        return offset + T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_SIZE;
    }

    proto_tree_add_uint_format_value(tree, hf_t7_eobi_security_reference_data_supplement, tvb, offset, T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_SIZE, (uint32_t)value, "%04u-%02u-%02u", (unsigned)(value / 10000), (unsigned)(value / 100 % 100), (unsigned)(value % 100));

    return offset + T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_SIZE;
}

/* Security Status */
#define T7_EOBI_SECURITY_STATUS_NAME     "Security Status"
#define T7_EOBI_SECURITY_STATUS_FIX      965
#define T7_EOBI_SECURITY_STATUS_FILTER   "t7.eobi.securitystatus"
#define T7_EOBI_SECURITY_STATUS_TYPE     FT_UINT8
#define T7_EOBI_SECURITY_STATUS_DISPLAY  BASE_CUSTOM
#define T7_EOBI_SECURITY_STATUS_MASK     0x0
#define T7_EOBI_SECURITY_STATUS_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_SECURITY_STATUS_SIZE     1

static const value_string t7_eobi_security_status_vals[] = {
    { 1, "Active" },
    { 2, "Inactive" },
    { 4, "Expired" },
    { 6, "Knocked Out" },
    { 7, "Knock Out Revoked" },
    { 9, "Suspended" },
    { 11, "Pending Deletion" },
    { 12, "Knocked Out And Suspended" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_security_status(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_security_status_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_security_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_security_status, tvb, offset, T7_EOBI_SECURITY_STATUS_SIZE, T7_EOBI_SECURITY_STATUS_ENCODING);

    return offset + T7_EOBI_SECURITY_STATUS_SIZE;
}

/* Security Sub Type */
#define T7_EOBI_SECURITY_SUB_TYPE_NAME     "Security Sub Type"
#define T7_EOBI_SECURITY_SUB_TYPE_FIX      762
#define T7_EOBI_SECURITY_SUB_TYPE_FILTER   "t7.eobi.securitysubtype"
#define T7_EOBI_SECURITY_SUB_TYPE_TYPE     FT_INT32
#define T7_EOBI_SECURITY_SUB_TYPE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_SECURITY_SUB_TYPE_MASK     0x0
#define T7_EOBI_SECURITY_SUB_TYPE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_SECURITY_SUB_TYPE_SIZE     4

static unsigned
parse_t7_eobi_security_sub_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_security_sub_type, tvb, offset, T7_EOBI_SECURITY_SUB_TYPE_SIZE, T7_EOBI_SECURITY_SUB_TYPE_ENCODING);

    return offset + T7_EOBI_SECURITY_SUB_TYPE_SIZE;
}

/* Security Trading Event */
#define T7_EOBI_SECURITY_TRADING_EVENT_NAME     "Security Trading Event"
#define T7_EOBI_SECURITY_TRADING_EVENT_FIX      1174
#define T7_EOBI_SECURITY_TRADING_EVENT_FILTER   "t7.eobi.securitytradingevent"
#define T7_EOBI_SECURITY_TRADING_EVENT_TYPE     FT_UINT8
#define T7_EOBI_SECURITY_TRADING_EVENT_DISPLAY  BASE_CUSTOM
#define T7_EOBI_SECURITY_TRADING_EVENT_MASK     0x0
#define T7_EOBI_SECURITY_TRADING_EVENT_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_SECURITY_TRADING_EVENT_SIZE     1

static const value_string t7_eobi_security_trading_event_vals[] = {
    { 10, "Price Volatility Auction Is Extended" },
    { 11, "Price Volatility Auction Is Extended Again" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_security_trading_event(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_security_trading_event_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_security_trading_event(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_security_trading_event, tvb, offset, T7_EOBI_SECURITY_TRADING_EVENT_SIZE, T7_EOBI_SECURITY_TRADING_EVENT_ENCODING);

    return offset + T7_EOBI_SECURITY_TRADING_EVENT_SIZE;
}

/* Security Trading Status */
#define T7_EOBI_SECURITY_TRADING_STATUS_NAME     "Security Trading Status"
#define T7_EOBI_SECURITY_TRADING_STATUS_FIX      326
#define T7_EOBI_SECURITY_TRADING_STATUS_FILTER   "t7.eobi.securitytradingstatus"
#define T7_EOBI_SECURITY_TRADING_STATUS_TYPE     FT_UINT8
#define T7_EOBI_SECURITY_TRADING_STATUS_DISPLAY  BASE_CUSTOM
#define T7_EOBI_SECURITY_TRADING_STATUS_MASK     0x0
#define T7_EOBI_SECURITY_TRADING_STATUS_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_SECURITY_TRADING_STATUS_SIZE     1

static const value_string t7_eobi_security_trading_status_vals[] = {
    { 2, "Trading Halt" },
    { 7, "Market Imbalance Buy" },
    { 8, "Market Imbalance Sell" },
    { 200, "Closed" },
    { 201, "Restricted" },
    { 202, "Book" },
    { 203, "Continuous" },
    { 204, "Opening Auction" },
    { 205, "Opening Auction Freeze" },
    { 206, "Intraday Auction" },
    { 207, "Intraday Auction Freeze" },
    { 208, "Circuit Breaker Auction" },
    { 209, "Circuit Breaker Auction Freeze" },
    { 210, "Closing Auction" },
    { 211, "Closing Auction Freeze" },
    { 212, "Ipo Auction" },
    { 213, "Ipo Auction Freeze" },
    { 214, "Pre Call" },
    { 215, "Call" },
    { 216, "Freeze" },
    { 217, "Trade At Close" },
    { 218, "Retail Pre Call" },
    { 219, "Retail Call" },
    { 220, "Circuit Breaker Auction Triggered By Static Limit Breach" },
    { 221, "Circuit Breaker Auction Triggered By Static Limit Breach Freeze" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_security_trading_status(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_security_trading_status_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_security_trading_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_security_trading_status, tvb, offset, T7_EOBI_SECURITY_TRADING_STATUS_SIZE, T7_EOBI_SECURITY_TRADING_STATUS_ENCODING);

    return offset + T7_EOBI_SECURITY_TRADING_STATUS_SIZE;
}

/* Security Type */
#define T7_EOBI_SECURITY_TYPE_NAME     "Security Type"
#define T7_EOBI_SECURITY_TYPE_FIX      167
#define T7_EOBI_SECURITY_TYPE_FILTER   "t7.eobi.securitytype"
#define T7_EOBI_SECURITY_TYPE_TYPE     FT_UINT8
#define T7_EOBI_SECURITY_TYPE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_SECURITY_TYPE_MASK     0x0
#define T7_EOBI_SECURITY_TYPE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_SECURITY_TYPE_SIZE     1

static const value_string t7_eobi_security_type_vals[] = {
    { 1, "Opt" },
    { 2, "Fut" },
    { 3, "Mleg" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_security_type(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_security_type_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_security_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_security_type, tvb, offset, T7_EOBI_SECURITY_TYPE_SIZE, T7_EOBI_SECURITY_TYPE_ENCODING);

    return offset + T7_EOBI_SECURITY_TYPE_SIZE;
}

/* Settl Method */
#define T7_EOBI_SETTL_METHOD_NAME     "Settl Method"
#define T7_EOBI_SETTL_METHOD_FIX      1193
#define T7_EOBI_SETTL_METHOD_FILTER   "t7.eobi.settlmethod"
#define T7_EOBI_SETTL_METHOD_TYPE     FT_UINT8
#define T7_EOBI_SETTL_METHOD_DISPLAY  BASE_CUSTOM
#define T7_EOBI_SETTL_METHOD_MASK     0x0
#define T7_EOBI_SETTL_METHOD_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_SETTL_METHOD_SIZE     1

static const value_string t7_eobi_settl_method_vals[] = {
    { 0, "Cash" },
    { 1, "Physical" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_settl_method(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_settl_method_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_settl_method(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_settl_method, tvb, offset, T7_EOBI_SETTL_METHOD_SIZE, T7_EOBI_SETTL_METHOD_ENCODING);

    return offset + T7_EOBI_SETTL_METHOD_SIZE;
}

/* Side */
#define T7_EOBI_SIDE_NAME     "Side"
#define T7_EOBI_SIDE_FIX      54
#define T7_EOBI_SIDE_FILTER   "t7.eobi.side"
#define T7_EOBI_SIDE_TYPE     FT_UINT8
#define T7_EOBI_SIDE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_SIDE_MASK     0x0
#define T7_EOBI_SIDE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_SIDE_SIZE     1

static const value_string t7_eobi_side_vals[] = {
    { 1, "Buy" },
    { 2, "Sell" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_side(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_side_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_side(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_side, tvb, offset, T7_EOBI_SIDE_SIZE, T7_EOBI_SIDE_ENCODING);

    return offset + T7_EOBI_SIDE_SIZE;
}

/* Sold Out Indicator */
#define T7_EOBI_SOLD_OUT_INDICATOR_NAME     "Sold Out Indicator"
#define T7_EOBI_SOLD_OUT_INDICATOR_FIX      25155
#define T7_EOBI_SOLD_OUT_INDICATOR_FILTER   "t7.eobi.soldoutindicator"
#define T7_EOBI_SOLD_OUT_INDICATOR_TYPE     FT_UINT8
#define T7_EOBI_SOLD_OUT_INDICATOR_DISPLAY  BASE_CUSTOM
#define T7_EOBI_SOLD_OUT_INDICATOR_MASK     0x0
#define T7_EOBI_SOLD_OUT_INDICATOR_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_SOLD_OUT_INDICATOR_SIZE     1

static const value_string t7_eobi_sold_out_indicator_vals[] = {
    { 1, "Sold Out" },
    { 0, "Not Sold Out" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_sold_out_indicator(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_sold_out_indicator_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_sold_out_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_sold_out_indicator, tvb, offset, T7_EOBI_SOLD_OUT_INDICATOR_SIZE, T7_EOBI_SOLD_OUT_INDICATOR_ENCODING);

    return offset + T7_EOBI_SOLD_OUT_INDICATOR_SIZE;
}

/* Strike Price */
#define T7_EOBI_STRIKE_PRICE_NAME     "Strike Price"
#define T7_EOBI_STRIKE_PRICE_FIX      202
#define T7_EOBI_STRIKE_PRICE_FILTER   "t7.eobi.strikeprice"
#define T7_EOBI_STRIKE_PRICE_TYPE     FT_INT64
#define T7_EOBI_STRIKE_PRICE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_STRIKE_PRICE_MASK     0x0
#define T7_EOBI_STRIKE_PRICE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_STRIKE_PRICE_SIZE     8

static unsigned
parse_t7_eobi_strike_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_strike_price, tvb, offset, T7_EOBI_STRIKE_PRICE_SIZE, T7_EOBI_STRIKE_PRICE_ENCODING);

    return offset + T7_EOBI_STRIKE_PRICE_SIZE;
}

/* Template Id values the dispatch switches on */
#define T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT       13400
#define T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT      13401
#define T7_EOBI_TEMPLATE_ID_ADD_SCALED_SIMPLE_INSTRUMENT 13402
#define T7_EOBI_TEMPLATE_ID_AUCTION_BBO                  13500
#define T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE       13501
#define T7_EOBI_TEMPLATE_ID_CROSS_REQUEST                13502
#define T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY            13202
#define T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION         13104
#define T7_EOBI_TEMPLATE_ID_HEARTBEAT                    13001
#define T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE      13301
#define T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY           13601
#define T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE 13302
#define T7_EOBI_TEMPLATE_ID_ORDER_ADD                    13100
#define T7_EOBI_TEMPLATE_ID_ORDER_DELETE                 13102
#define T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE            13103
#define T7_EOBI_TEMPLATE_ID_ORDER_MODIFY                 13101
#define T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO       13106
#define T7_EOBI_TEMPLATE_ID_PACKET_HEADER_13002          13002
#define T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION      13105
#define T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE         13300
#define T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY              13600
#define T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST                13503
#define T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER               13602
#define T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT             13203
#define T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK                  13504
#define T7_EOBI_TEMPLATE_ID_TRADE_REPORT                 13201
#define T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL               13200
#define T7_EOBI_TEMPLATE_ID_PACKET_HEADER_13000          13000
#define T7_EOBI_TEMPLATE_ID_PACKET_HEADER_13005          13005
#define T7_EOBI_TEMPLATE_ID_PACKET_HEADER_13004          13004
#define T7_EOBI_TEMPLATE_ID_PACKET_HEADER_13003          13003

/* Template Id */
#define T7_EOBI_TEMPLATE_ID_NAME        "Template Id"
#define T7_EOBI_TEMPLATE_ID_DESCRIPTION "SBE template identifier of the packet header (e.g., 13004 RefreshHeader / 13005 BeaconMessage)"
#define T7_EOBI_TEMPLATE_ID_FIX         28500
#define T7_EOBI_TEMPLATE_ID_FILTER      "t7.eobi.templateid"
#define T7_EOBI_TEMPLATE_ID_TYPE        FT_UINT16
#define T7_EOBI_TEMPLATE_ID_DISPLAY     BASE_CUSTOM
#define T7_EOBI_TEMPLATE_ID_MASK        0x0
#define T7_EOBI_TEMPLATE_ID_ENCODING    ENC_LITTLE_ENDIAN
#define T7_EOBI_TEMPLATE_ID_SIZE        2

static const value_string t7_eobi_template_id_vals[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT, "Add Flexible Instrument" },
    { T7_EOBI_TEMPLATE_ID_ADD_SCALED_SIMPLE_INSTRUMENT, "Add Scaled Simple Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE, "Mass Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PACKET_HEADER_13002, "Packet Header" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT, "Tes Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { T7_EOBI_TEMPLATE_ID_PACKET_HEADER_13000, "Packet Header" },
    { T7_EOBI_TEMPLATE_ID_PACKET_HEADER_13005, "Packet Header" },
    { T7_EOBI_TEMPLATE_ID_PACKET_HEADER_13004, "Packet Header" },
    { T7_EOBI_TEMPLATE_ID_PACKET_HEADER_13003, "Packet Header" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_template_id(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFFFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_template_id_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_template_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_template_id, tvb, offset, T7_EOBI_TEMPLATE_ID_SIZE, T7_EOBI_TEMPLATE_ID_ENCODING);

    return offset + T7_EOBI_TEMPLATE_ID_SIZE;
}

/* Tes Security Mass Status */
#define T7_EOBI_TES_SECURITY_MASS_STATUS_NAME     "Tes Security Mass Status"
#define T7_EOBI_TES_SECURITY_MASS_STATUS_FIX      35045
#define T7_EOBI_TES_SECURITY_MASS_STATUS_FILTER   "t7.eobi.tessecuritymassstatus"
#define T7_EOBI_TES_SECURITY_MASS_STATUS_TYPE     FT_UINT8
#define T7_EOBI_TES_SECURITY_MASS_STATUS_DISPLAY  BASE_CUSTOM
#define T7_EOBI_TES_SECURITY_MASS_STATUS_MASK     0x0
#define T7_EOBI_TES_SECURITY_MASS_STATUS_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_TES_SECURITY_MASS_STATUS_SIZE     1

static const value_string t7_eobi_tes_security_mass_status_vals[] = {
    { 1, "Active" },
    { 2, "Inactive" },
    { 4, "Expired" },
    { 9, "Suspended" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_tes_security_mass_status(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_tes_security_mass_status_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_tes_security_mass_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_tes_security_mass_status, tvb, offset, T7_EOBI_TES_SECURITY_MASS_STATUS_SIZE, T7_EOBI_TES_SECURITY_MASS_STATUS_ENCODING);

    return offset + T7_EOBI_TES_SECURITY_MASS_STATUS_SIZE;
}

/* Tes Security Status */
#define T7_EOBI_TES_SECURITY_STATUS_NAME     "Tes Security Status"
#define T7_EOBI_TES_SECURITY_STATUS_FIX      25045
#define T7_EOBI_TES_SECURITY_STATUS_FILTER   "t7.eobi.tessecuritystatus"
#define T7_EOBI_TES_SECURITY_STATUS_TYPE     FT_UINT8
#define T7_EOBI_TES_SECURITY_STATUS_DISPLAY  BASE_CUSTOM
#define T7_EOBI_TES_SECURITY_STATUS_MASK     0x0
#define T7_EOBI_TES_SECURITY_STATUS_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_TES_SECURITY_STATUS_SIZE     1

static const value_string t7_eobi_tes_security_status_vals[] = {
    { 1, "Active" },
    { 2, "Inactive" },
    { 4, "Expired" },
    { 9, "Suspended" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_tes_security_status(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_tes_security_status_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_tes_security_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_tes_security_status, tvb, offset, T7_EOBI_TES_SECURITY_STATUS_SIZE, T7_EOBI_TES_SECURITY_STATUS_ENCODING);

    return offset + T7_EOBI_TES_SECURITY_STATUS_SIZE;
}

/* Tes Trad Ses Status */
#define T7_EOBI_TES_TRAD_SES_STATUS_NAME     "Tes Trad Ses Status"
#define T7_EOBI_TES_TRAD_SES_STATUS_FIX      25044
#define T7_EOBI_TES_TRAD_SES_STATUS_FILTER   "t7.eobi.testradsesstatus"
#define T7_EOBI_TES_TRAD_SES_STATUS_TYPE     FT_UINT8
#define T7_EOBI_TES_TRAD_SES_STATUS_DISPLAY  BASE_CUSTOM
#define T7_EOBI_TES_TRAD_SES_STATUS_MASK     0x0
#define T7_EOBI_TES_TRAD_SES_STATUS_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_TES_TRAD_SES_STATUS_SIZE     1

static const value_string t7_eobi_tes_trad_ses_status_vals[] = {
    { 1, "Halted" },
    { 2, "Open" },
    { 3, "Closed" },
    { 5, "Pre Close" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_tes_trad_ses_status(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_tes_trad_ses_status_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_tes_trad_ses_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_tes_trad_ses_status, tvb, offset, T7_EOBI_TES_TRAD_SES_STATUS_SIZE, T7_EOBI_TES_TRAD_SES_STATUS_ENCODING);

    return offset + T7_EOBI_TES_TRAD_SES_STATUS_SIZE;
}

/* Tot No Orders */
#define T7_EOBI_TOT_NO_ORDERS_NAME     "Tot No Orders"
#define T7_EOBI_TOT_NO_ORDERS_FIX      68
#define T7_EOBI_TOT_NO_ORDERS_FILTER   "t7.eobi.totnoorders"
#define T7_EOBI_TOT_NO_ORDERS_TYPE     FT_UINT16
#define T7_EOBI_TOT_NO_ORDERS_DISPLAY  BASE_CUSTOM
#define T7_EOBI_TOT_NO_ORDERS_MASK     0x0
#define T7_EOBI_TOT_NO_ORDERS_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_TOT_NO_ORDERS_SIZE     2

static unsigned
parse_t7_eobi_tot_no_orders(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_tot_no_orders, tvb, offset, T7_EOBI_TOT_NO_ORDERS_SIZE, T7_EOBI_TOT_NO_ORDERS_ENCODING);

    return offset + T7_EOBI_TOT_NO_ORDERS_SIZE;
}

/* Trad Ses Status */
#define T7_EOBI_TRAD_SES_STATUS_NAME     "Trad Ses Status"
#define T7_EOBI_TRAD_SES_STATUS_FIX      340
#define T7_EOBI_TRAD_SES_STATUS_FILTER   "t7.eobi.tradsesstatus"
#define T7_EOBI_TRAD_SES_STATUS_TYPE     FT_UINT8
#define T7_EOBI_TRAD_SES_STATUS_DISPLAY  BASE_CUSTOM
#define T7_EOBI_TRAD_SES_STATUS_MASK     0x0
#define T7_EOBI_TRAD_SES_STATUS_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_TRAD_SES_STATUS_SIZE     1

static const value_string t7_eobi_trad_ses_status_vals[] = {
    { 1, "Halted" },
    { 2, "Open" },
    { 3, "Closed" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_trad_ses_status(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_trad_ses_status_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_trad_ses_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_trad_ses_status, tvb, offset, T7_EOBI_TRAD_SES_STATUS_SIZE, T7_EOBI_TRAD_SES_STATUS_ENCODING);

    return offset + T7_EOBI_TRAD_SES_STATUS_SIZE;
}

/* Trade Condition */
#define T7_EOBI_TRADE_CONDITION_NAME     "Trade Condition"
#define T7_EOBI_TRADE_CONDITION_FIX      277
#define T7_EOBI_TRADE_CONDITION_FILTER   "t7.eobi.tradecondition"
#define T7_EOBI_TRADE_CONDITION_TYPE     FT_UINT16
#define T7_EOBI_TRADE_CONDITION_DISPLAY  BASE_CUSTOM
#define T7_EOBI_TRADE_CONDITION_MASK     0x0
#define T7_EOBI_TRADE_CONDITION_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_TRADE_CONDITION_SIZE     2

static const value_string t7_eobi_trade_condition_vals[] = {
    { 1, "Implied Trade" },
    { 107, "Out Of Sequence" },
    { 155, "Midpoint Price" },
    { 156, "Trading On Terms Of Issue" },
    { 596, "Special Auction" },
    { 624, "Trade At Close" },
    { 743, "Retail" },
    { 206, "Auction Volume Discovery" },
    { 153, "Systematic Internalizer" },
    { 86, "Special Auction Price" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_trade_condition(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFFFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_trade_condition_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_trade_condition(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_trade_condition, tvb, offset, T7_EOBI_TRADE_CONDITION_SIZE, T7_EOBI_TRADE_CONDITION_ENCODING);

    return offset + T7_EOBI_TRADE_CONDITION_SIZE;
}

/* Trade Condition V80 */
#define T7_EOBI_TRADE_CONDITION_V80_NAME     "Trade Condition"
#define T7_EOBI_TRADE_CONDITION_V80_FIX      277
#define T7_EOBI_TRADE_CONDITION_V80_FILTER   "t7.eobi.tradecondition"
#define T7_EOBI_TRADE_CONDITION_V80_TYPE     FT_UINT8
#define T7_EOBI_TRADE_CONDITION_V80_DISPLAY  BASE_CUSTOM
#define T7_EOBI_TRADE_CONDITION_V80_MASK     0x0
#define T7_EOBI_TRADE_CONDITION_V80_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_TRADE_CONDITION_V80_SIZE     1

static const value_string t7_eobi_trade_condition_v80_vals[] = {
    { 1, "Implied Trade" },
    { 107, "Out Of Sequence" },
    { 155, "Midpoint Price" },
    { 156, "Trading On Terms Of Issue" },
    { 596, "Special Auction" },
    { 624, "Trade At Close" },
    { 743, "Retail" },
    { 206, "Auction Volume Discovery" },
    { 153, "Systematic Internalizer" },
    { 86, "Special Auction Price" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_trade_condition_v80(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_trade_condition_v80_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_trade_condition_v80(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_trade_condition_v80, tvb, offset, T7_EOBI_TRADE_CONDITION_V80_SIZE, T7_EOBI_TRADE_CONDITION_V80_ENCODING);

    return offset + T7_EOBI_TRADE_CONDITION_V80_SIZE;
}

/* Trading Hhi Indicator */
#define T7_EOBI_TRADING_HHI_INDICATOR_NAME     "Trading Hhi Indicator"
#define T7_EOBI_TRADING_HHI_INDICATOR_FIX      25230
#define T7_EOBI_TRADING_HHI_INDICATOR_FILTER   "t7.eobi.tradinghhiindicator"
#define T7_EOBI_TRADING_HHI_INDICATOR_TYPE     FT_UINT8
#define T7_EOBI_TRADING_HHI_INDICATOR_DISPLAY  BASE_CUSTOM
#define T7_EOBI_TRADING_HHI_INDICATOR_MASK     0x0
#define T7_EOBI_TRADING_HHI_INDICATOR_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_TRADING_HHI_INDICATOR_SIZE     1

static unsigned
parse_t7_eobi_trading_hhi_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_trading_hhi_indicator, tvb, offset, T7_EOBI_TRADING_HHI_INDICATOR_SIZE, T7_EOBI_TRADING_HHI_INDICATOR_ENCODING);

    return offset + T7_EOBI_TRADING_HHI_INDICATOR_SIZE;
}

/* Trading Session Id */
#define T7_EOBI_TRADING_SESSION_ID_NAME     "Trading Session Id"
#define T7_EOBI_TRADING_SESSION_ID_FIX      336
#define T7_EOBI_TRADING_SESSION_ID_FILTER   "t7.eobi.tradingsessionid"
#define T7_EOBI_TRADING_SESSION_ID_TYPE     FT_UINT8
#define T7_EOBI_TRADING_SESSION_ID_DISPLAY  BASE_CUSTOM
#define T7_EOBI_TRADING_SESSION_ID_MASK     0x0
#define T7_EOBI_TRADING_SESSION_ID_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_TRADING_SESSION_ID_SIZE     1

static const value_string t7_eobi_trading_session_id_vals[] = {
    { 1, "Day" },
    { 3, "Morning" },
    { 5, "Evening" },
    { 6, "After Hours" },
    { 7, "Holiday" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_trading_session_id(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_trading_session_id_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_trading_session_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_trading_session_id, tvb, offset, T7_EOBI_TRADING_SESSION_ID_SIZE, T7_EOBI_TRADING_SESSION_ID_ENCODING);

    return offset + T7_EOBI_TRADING_SESSION_ID_SIZE;
}

/* Trading Session Sub Id */
#define T7_EOBI_TRADING_SESSION_SUB_ID_NAME     "Trading Session Sub Id"
#define T7_EOBI_TRADING_SESSION_SUB_ID_FIX      625
#define T7_EOBI_TRADING_SESSION_SUB_ID_FILTER   "t7.eobi.tradingsessionsubid"
#define T7_EOBI_TRADING_SESSION_SUB_ID_TYPE     FT_UINT8
#define T7_EOBI_TRADING_SESSION_SUB_ID_DISPLAY  BASE_CUSTOM
#define T7_EOBI_TRADING_SESSION_SUB_ID_MASK     0x0
#define T7_EOBI_TRADING_SESSION_SUB_ID_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_TRADING_SESSION_SUB_ID_SIZE     1

static const value_string t7_eobi_trading_session_sub_id_vals[] = {
    { 1, "Pre Trading" },
    { 3, "Continuous" },
    { 4, "Closing" },
    { 5, "Post Trading" },
    { 7, "Quiescent" },
    { 10, "Out Of Main Session Trading" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_trading_session_sub_id(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_trading_session_sub_id_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_trading_session_sub_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_trading_session_sub_id, tvb, offset, T7_EOBI_TRADING_SESSION_SUB_ID_SIZE, T7_EOBI_TRADING_SESSION_SUB_ID_ENCODING);

    return offset + T7_EOBI_TRADING_SESSION_SUB_ID_SIZE;
}

/* Trading Style */
#define T7_EOBI_TRADING_STYLE_NAME     "Trading Style"
#define T7_EOBI_TRADING_STYLE_FIX      31194
#define T7_EOBI_TRADING_STYLE_FILTER   "t7.eobi.tradingstyle"
#define T7_EOBI_TRADING_STYLE_TYPE     FT_UINT8
#define T7_EOBI_TRADING_STYLE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_TRADING_STYLE_MASK     0x0
#define T7_EOBI_TRADING_STYLE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_TRADING_STYLE_SIZE     1

static const value_string t7_eobi_trading_style_vals[] = {
    { 1, "Regular" },
    { 2, "Trftac" },
    { 3, "Trftam" },
    { 4, "Moc" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_trading_style(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_trading_style_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_trading_style(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_trading_style, tvb, offset, T7_EOBI_TRADING_STYLE_SIZE, T7_EOBI_TRADING_STYLE_ENCODING);

    return offset + T7_EOBI_TRADING_STYLE_SIZE;
}

/* Trans Bkd Time */
#define T7_EOBI_TRANS_BKD_TIME_NAME     "Trans Bkd Time"
#define T7_EOBI_TRANS_BKD_TIME_FIX      483
#define T7_EOBI_TRANS_BKD_TIME_FILTER   "t7.eobi.transbkdtime"
#define T7_EOBI_TRANS_BKD_TIME_TYPE     FT_ABSOLUTE_TIME
#define T7_EOBI_TRANS_BKD_TIME_DISPLAY  ABSOLUTE_TIME_UTC
#define T7_EOBI_TRANS_BKD_TIME_MASK     0x0
#define T7_EOBI_TRANS_BKD_TIME_ENCODING ENC_TIME_NSECS | ENC_LITTLE_ENDIAN
#define T7_EOBI_TRANS_BKD_TIME_SIZE     8

static unsigned
parse_t7_eobi_trans_bkd_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if ((int64_t)tvb_get_letoh64(tvb, offset) == 0xFFFFFFFFFFFFFFFF) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_t7_eobi_trans_bkd_time, tvb, offset, T7_EOBI_TRANS_BKD_TIME_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_t7_eobi_trans_bkd_time, tvb, offset, T7_EOBI_TRANS_BKD_TIME_SIZE, T7_EOBI_TRANS_BKD_TIME_ENCODING);
    }

    return offset + T7_EOBI_TRANS_BKD_TIME_SIZE;
}

/* Transact Time */
#define T7_EOBI_TRANSACT_TIME_NAME        "Transact Time"
#define T7_EOBI_TRANSACT_TIME_DESCRIPTION "Matching-engine transaction time in nanoseconds since Unix epoch"
#define T7_EOBI_TRANSACT_TIME_FIX         60
#define T7_EOBI_TRANSACT_TIME_FILTER      "t7.eobi.transacttime"
#define T7_EOBI_TRANSACT_TIME_TYPE        FT_ABSOLUTE_TIME
#define T7_EOBI_TRANSACT_TIME_DISPLAY     ABSOLUTE_TIME_UTC
#define T7_EOBI_TRANSACT_TIME_MASK        0x0
#define T7_EOBI_TRANSACT_TIME_ENCODING    ENC_TIME_NSECS | ENC_LITTLE_ENDIAN
#define T7_EOBI_TRANSACT_TIME_SIZE        8

static unsigned
parse_t7_eobi_transact_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if ((int64_t)tvb_get_letoh64(tvb, offset) == 0xFFFFFFFFFFFFFFFF) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_t7_eobi_transact_time, tvb, offset, T7_EOBI_TRANSACT_TIME_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_t7_eobi_transact_time, tvb, offset, T7_EOBI_TRANSACT_TIME_SIZE, T7_EOBI_TRANSACT_TIME_ENCODING);
    }

    return offset + T7_EOBI_TRANSACT_TIME_SIZE;
}

/* Trd Match Id */
#define T7_EOBI_TRD_MATCH_ID_NAME     "Trd Match Id"
#define T7_EOBI_TRD_MATCH_ID_FIX      880
#define T7_EOBI_TRD_MATCH_ID_FILTER   "t7.eobi.trdmatchid"
#define T7_EOBI_TRD_MATCH_ID_TYPE     FT_UINT32
#define T7_EOBI_TRD_MATCH_ID_DISPLAY  BASE_CUSTOM
#define T7_EOBI_TRD_MATCH_ID_MASK     0x0
#define T7_EOBI_TRD_MATCH_ID_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_TRD_MATCH_ID_SIZE     4

static unsigned
parse_t7_eobi_trd_match_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_trd_match_id, tvb, offset, T7_EOBI_TRD_MATCH_ID_SIZE, T7_EOBI_TRD_MATCH_ID_ENCODING);

    return offset + T7_EOBI_TRD_MATCH_ID_SIZE;
}

/* Trd Reg Ts Execution Time */
#define T7_EOBI_TRD_REG_TS_EXECUTION_TIME_NAME     "Trd Reg Ts Execution Time"
#define T7_EOBI_TRD_REG_TS_EXECUTION_TIME_FIX      21001
#define T7_EOBI_TRD_REG_TS_EXECUTION_TIME_FILTER   "t7.eobi.trdregtsexecutiontime"
#define T7_EOBI_TRD_REG_TS_EXECUTION_TIME_TYPE     FT_ABSOLUTE_TIME
#define T7_EOBI_TRD_REG_TS_EXECUTION_TIME_DISPLAY  ABSOLUTE_TIME_UTC
#define T7_EOBI_TRD_REG_TS_EXECUTION_TIME_MASK     0x0
#define T7_EOBI_TRD_REG_TS_EXECUTION_TIME_ENCODING ENC_TIME_NSECS | ENC_LITTLE_ENDIAN
#define T7_EOBI_TRD_REG_TS_EXECUTION_TIME_SIZE     8

static unsigned
parse_t7_eobi_trd_reg_ts_execution_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if ((int64_t)tvb_get_letoh64(tvb, offset) == 0xFFFFFFFFFFFFFFFF) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_t7_eobi_trd_reg_ts_execution_time, tvb, offset, T7_EOBI_TRD_REG_TS_EXECUTION_TIME_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_t7_eobi_trd_reg_ts_execution_time, tvb, offset, T7_EOBI_TRD_REG_TS_EXECUTION_TIME_SIZE, T7_EOBI_TRD_REG_TS_EXECUTION_TIME_ENCODING);
    }

    return offset + T7_EOBI_TRD_REG_TS_EXECUTION_TIME_SIZE;
}

/* Trd Reg Ts Prev Time Priority */
#define T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_NAME     "Trd Reg Ts Prev Time Priority"
#define T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_FIX      21026
#define T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_FILTER   "t7.eobi.trdregtsprevtimepriority"
#define T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_TYPE     FT_ABSOLUTE_TIME
#define T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_DISPLAY  ABSOLUTE_TIME_UTC
#define T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_MASK     0x0
#define T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_ENCODING ENC_TIME_NSECS | ENC_LITTLE_ENDIAN
#define T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_SIZE     8

static unsigned
parse_t7_eobi_trd_reg_ts_prev_time_priority(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if ((int64_t)tvb_get_letoh64(tvb, offset) == 0xFFFFFFFFFFFFFFFF) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_t7_eobi_trd_reg_ts_prev_time_priority, tvb, offset, T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_t7_eobi_trd_reg_ts_prev_time_priority, tvb, offset, T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_SIZE, T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_ENCODING);
    }

    return offset + T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_SIZE;
}

/* Trd Reg Ts Time In */
#define T7_EOBI_TRD_REG_TS_TIME_IN_NAME     "Trd Reg Ts Time In"
#define T7_EOBI_TRD_REG_TS_TIME_IN_FIX      21002
#define T7_EOBI_TRD_REG_TS_TIME_IN_FILTER   "t7.eobi.trdregtstimein"
#define T7_EOBI_TRD_REG_TS_TIME_IN_TYPE     FT_ABSOLUTE_TIME
#define T7_EOBI_TRD_REG_TS_TIME_IN_DISPLAY  ABSOLUTE_TIME_UTC
#define T7_EOBI_TRD_REG_TS_TIME_IN_MASK     0x0
#define T7_EOBI_TRD_REG_TS_TIME_IN_ENCODING ENC_TIME_NSECS | ENC_LITTLE_ENDIAN
#define T7_EOBI_TRD_REG_TS_TIME_IN_SIZE     8

static unsigned
parse_t7_eobi_trd_reg_ts_time_in(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if ((int64_t)tvb_get_letoh64(tvb, offset) == 0xFFFFFFFFFFFFFFFF) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_t7_eobi_trd_reg_ts_time_in, tvb, offset, T7_EOBI_TRD_REG_TS_TIME_IN_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_t7_eobi_trd_reg_ts_time_in, tvb, offset, T7_EOBI_TRD_REG_TS_TIME_IN_SIZE, T7_EOBI_TRD_REG_TS_TIME_IN_ENCODING);
    }

    return offset + T7_EOBI_TRD_REG_TS_TIME_IN_SIZE;
}

/* Trd Reg Ts Time Priority */
#define T7_EOBI_TRD_REG_TS_TIME_PRIORITY_NAME     "Trd Reg Ts Time Priority"
#define T7_EOBI_TRD_REG_TS_TIME_PRIORITY_FIX      21008
#define T7_EOBI_TRD_REG_TS_TIME_PRIORITY_FILTER   "t7.eobi.trdregtstimepriority"
#define T7_EOBI_TRD_REG_TS_TIME_PRIORITY_TYPE     FT_ABSOLUTE_TIME
#define T7_EOBI_TRD_REG_TS_TIME_PRIORITY_DISPLAY  ABSOLUTE_TIME_UTC
#define T7_EOBI_TRD_REG_TS_TIME_PRIORITY_MASK     0x0
#define T7_EOBI_TRD_REG_TS_TIME_PRIORITY_ENCODING ENC_TIME_NSECS | ENC_LITTLE_ENDIAN
#define T7_EOBI_TRD_REG_TS_TIME_PRIORITY_SIZE     8

static unsigned
parse_t7_eobi_trd_reg_ts_time_priority(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if ((int64_t)tvb_get_letoh64(tvb, offset) == 0xFFFFFFFFFFFFFFFF) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_t7_eobi_trd_reg_ts_time_priority, tvb, offset, T7_EOBI_TRD_REG_TS_TIME_PRIORITY_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_t7_eobi_trd_reg_ts_time_priority, tvb, offset, T7_EOBI_TRD_REG_TS_TIME_PRIORITY_SIZE, T7_EOBI_TRD_REG_TS_TIME_PRIORITY_ENCODING);
    }

    return offset + T7_EOBI_TRD_REG_TS_TIME_PRIORITY_SIZE;
}

/* Trd Type */
#define T7_EOBI_TRD_TYPE_NAME     "Trd Type"
#define T7_EOBI_TRD_TYPE_FIX      828
#define T7_EOBI_TRD_TYPE_FILTER   "t7.eobi.trdtype"
#define T7_EOBI_TRD_TYPE_TYPE     FT_UINT16
#define T7_EOBI_TRD_TYPE_DISPLAY  BASE_CUSTOM
#define T7_EOBI_TRD_TYPE_MASK     0x0
#define T7_EOBI_TRD_TYPE_ENCODING ENC_LITTLE_ENDIAN
#define T7_EOBI_TRD_TYPE_SIZE     2

static const value_string t7_eobi_trd_type_vals[] = {
    { 1, "Block Trade" },
    { 2, "Efp" },
    { 12, "Efs" },
    { 54, "Otc" },
    { 55, "Exchange Basis Facility" },
    { 1000, "Vola Trade" },
    { 1001, "Efp Fin Trade" },
    { 1002, "Efp Index Futures Trade" },
    { 1004, "Block Trade At Market" },
    { 1006, "Xetra Eurex Enlight Triggered Trade" },
    { 1007, "Block Qtpip Trade" },
    { 1017, "Delta Trade At Market" },
    { 50, "Portfolio Compression Trade" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
t7_eobi_format_trd_type(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0xFFFF) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, t7_eobi_trd_type_vals, "Unknown"), value);
}

static unsigned
parse_t7_eobi_trd_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_t7_eobi_trd_type, tvb, offset, T7_EOBI_TRD_TYPE_SIZE, T7_EOBI_TRD_TYPE_ENCODING);

    return offset + T7_EOBI_TRD_TYPE_SIZE;
}

/*
 * T7 Eobi Structs
 */

/* Message and group dissect methods */
static unsigned dissect_t7_eobi_message_header_comp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_complex_instrument(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrmt_leg_grp_comp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_t7_eobi_add_flexible_instrument(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_scaled_simple_instrument(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_related_instrument_grp_comp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_auction_bbo(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_auction_clearing_price(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_cross_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_remaining_order_details_comp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_full_order_execution(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_heartbeat(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_state_change(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_summary(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_md_instrument_entry_grp_comp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_t7_eobi_mass_instrument_state_change(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_sec_mass_stat_grp_comp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_t7_eobi_order_add(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_details_comp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_delete(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_mass_delete(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_same_prio(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_partial_order_execution(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_state_change(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_summary(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_quote_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_snapshot_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_tes_trade_report(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_top_of_book(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_report(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_reversal(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_md_trade_entry_grp_comp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_t7_eobi_instrument_summary_v131(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_md_instrument_entry_grp_comp_v131(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_t7_eobi_trade_reversal_v131(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_md_trade_entry_grp_comp_v131(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_t7_eobi_add_complex_instrument_v130(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrmt_leg_grp_comp_v130(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_t7_eobi_add_complex_instrument_v121(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_flexible_instrument_v121(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_tes_trade_report_v121(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_complex_instrument_v120(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_flexible_instrument_v120(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_tes_trade_report_v120(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_complex_instrument_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_flexible_instrument_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_tes_trade_report_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_complex_instrument_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_flexible_instrument_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_tes_trade_report_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_complex_instrument_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_full_order_execution_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_state_change_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_summary_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_md_instrument_entry_grp_comp_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_t7_eobi_mass_instrument_state_change_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_sec_mass_stat_grp_comp_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_t7_eobi_order_add_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_details_comp_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_delete_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_same_prio_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_partial_order_execution_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_state_change_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_summary_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_snapshot_order_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_reversal_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_complex_instrument_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_full_order_execution_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_state_change_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_summary_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_mass_instrument_state_change_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_add_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_delete_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_same_prio_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_partial_order_execution_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_state_change_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_summary_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_snapshot_order_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_reversal_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_complex_instrument_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_full_order_execution_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_state_change_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_summary_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_mass_instrument_state_change_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_sec_mass_stat_grp_comp_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_t7_eobi_order_add_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_delete_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_same_prio_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_partial_order_execution_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_state_change_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_summary_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_snapshot_order_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_reversal_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_complex_instrument_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_full_order_execution_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_state_change_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_summary_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_mass_instrument_state_change_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_add_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_delete_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_same_prio_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_partial_order_execution_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_state_change_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_summary_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_snapshot_order_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_reversal_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_complex_instrument_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_full_order_execution_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_state_change_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_summary_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_mass_instrument_state_change_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_add_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_delete_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_same_prio_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_partial_order_execution_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_state_change_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_summary_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_snapshot_order_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_top_of_book_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_reversal_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_complex_instrument_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_full_order_execution_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_state_change_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_summary_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_md_instrument_entry_grp_comp_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_t7_eobi_mass_instrument_state_change_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_add_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_delete_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_same_prio_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_partial_order_execution_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_state_change_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_summary_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_snapshot_order_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_top_of_book_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_report_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_reversal_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_complex_instrument_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_full_order_execution_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_state_change_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_summary_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_add_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_delete_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_same_prio_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_partial_order_execution_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_state_change_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_summary_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_snapshot_order_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_top_of_book_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_report_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_reversal_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_complex_instrument_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrmt_leg_grp_comp_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_t7_eobi_auction_bbo_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_full_order_execution_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_state_change_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_summary_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_add_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_delete_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_same_prio_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_partial_order_execution_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_state_change_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_summary_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_snapshot_order_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_top_of_book_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_report_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_reversal_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_complex_instrument_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_auction_bbo_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_auction_clearing_price_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_cross_request_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_full_order_execution_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_state_change_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_summary_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_md_instrument_entry_grp_comp_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_t7_eobi_order_add_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_details_comp_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_delete_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_same_prio_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_partial_order_execution_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_state_change_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_summary_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_quote_request_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_snapshot_order_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_top_of_book_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_report_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_reversal_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_md_trade_entry_grp_comp_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_t7_eobi_add_complex_instrument_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_auction_bbo_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_auction_clearing_price_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_cross_request_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_full_order_execution_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_state_change_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_summary_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_add_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_delete_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_same_prio_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_partial_order_execution_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_state_change_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_summary_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_quote_request_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_snapshot_order_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_top_of_book_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_report_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_reversal_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_complex_instrument_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_auction_bbo_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_auction_clearing_price_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_cross_request_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_full_order_execution_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_state_change_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_summary_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_md_instrument_entry_grp_comp_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_t7_eobi_order_add_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_delete_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_same_prio_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_partial_order_execution_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_state_change_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_summary_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_quote_request_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_snapshot_order_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_top_of_book_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_report_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_reversal_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_md_trade_entry_grp_comp_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_t7_eobi_add_complex_instrument_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_auction_bbo_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_auction_clearing_price_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_cross_request_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_full_order_execution_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_state_change_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_summary_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_add_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_delete_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_same_prio_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_partial_order_execution_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_state_change_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_summary_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_quote_request_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_snapshot_order_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_top_of_book_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_report_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_reversal_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_complex_instrument_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_auction_bbo_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_auction_clearing_price_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_cross_request_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_full_order_execution_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_state_change_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_summary_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_add_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_details_comp_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_delete_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_same_prio_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_partial_order_execution_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_state_change_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_summary_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_quote_request_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_snapshot_order_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_top_of_book_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_report_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_reversal_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_add_complex_instrument_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_auction_bbo_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_auction_clearing_price_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_cross_request_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_execution_summary_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_full_order_execution_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_state_change_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_instrument_summary_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_add_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_delete_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_order_modify_same_prio_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_partial_order_execution_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_state_change_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_product_summary_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_quote_request_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_snapshot_order_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_top_of_book_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_report_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_trade_reversal_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_eobi_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v131(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v130(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v121(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v120(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_t7_eobi_payload_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);

/* Message Header Comp */
static unsigned
dissect_t7_eobi_message_header_comp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_message_header_comp, &item, "Message Header Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_body_len(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_template_id(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_msg_seq_num(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Add Complex Instrument */
static unsigned
dissect_t7_eobi_add_complex_instrument(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_desc(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_quantity_scaling_factor(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_leg_ratio_multiplier(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_last_fragment(tvb, pinfo, tree, offset);

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Instrmt Leg Grp Comp */
static unsigned
dissect_t7_eobi_instrmt_leg_grp_comp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = t7_eobi_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_t7_eobi_instrmt_leg_grp_comp, &item, "Instrmt Leg Grp Comp %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_instrmt_leg_grp_comp, &item, "Instrmt Leg Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_leg_symbol(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_leg_security_id(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_leg_price(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_leg_ratio_qty(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_leg_security_type(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_leg_side(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_related_price_type(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_trading_style(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_related_price(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Add Flexible Instrument */
static unsigned
dissect_t7_eobi_add_flexible_instrument(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_desc(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_put_or_call(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exercise_style(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_settl_method(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_maturity_date(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_strike_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_opt_attribute(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_contract_date(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_reference_data_supplement(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;

    return offset;
}

/* Add Scaled Simple Instrument */
static unsigned
dissect_t7_eobi_add_scaled_simple_instrument(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_desc(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_type(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_quantity_scaling_factor(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = dissect_t7_eobi_related_instrument_grp_comp(tvb, pinfo, tree, offset);

    return offset;
}

/* Related Instrument Grp Comp */
static unsigned
dissect_t7_eobi_related_instrument_grp_comp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_related_instrument_grp_comp, &item, "Related Instrument Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_related_security_id(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Auction Bbo */
static unsigned
dissect_t7_eobi_auction_bbo(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_size(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_size(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_potential_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_ord_type(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad5, tvb, offset, T7_EOBI_PAD_5_SIZE, T7_EOBI_PAD_5_ENCODING); } offset += T7_EOBI_PAD_5_SIZE;

    return offset;
}

/* Auction Clearing Price */
static unsigned
dissect_t7_eobi_auction_clearing_price(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_imbalance_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_potential_security_trading_event(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    return offset;
}

/* Cross Request */
static unsigned
dissect_t7_eobi_cross_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_cross_request_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_input_source(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad5, tvb, offset, T7_EOBI_PAD_5_SIZE, T7_EOBI_PAD_5_ENCODING); } offset += T7_EOBI_PAD_5_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Execution Summary */
static unsigned
dissect_t7_eobi_execution_summary(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_hhi_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_remaining_order_details_comp(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_cxl_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Remaining Order Details Comp */
static unsigned
dissect_t7_eobi_remaining_order_details_comp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_remaining_order_details_comp, &item, "Remaining Order Details Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_trd_reg_ts_prev_time_priority(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_display_qty(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Full Order Execution */
static unsigned
dissect_t7_eobi_full_order_execution(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_hhi_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Heartbeat */
static unsigned
dissect_t7_eobi_heartbeat(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;

    return offset;
}

/* Instrument State Change */
static unsigned
dissect_t7_eobi_instrument_state_change(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_high_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_low_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tes_security_status(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Instrument Summary */
static unsigned
dissect_t7_eobi_instrument_summary(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tot_no_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_high_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_low_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tes_security_status(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad5, tvb, offset, T7_EOBI_PAD_5_SIZE, T7_EOBI_PAD_5_ENCODING); } offset += T7_EOBI_PAD_5_SIZE;

    /* Md Instrument Entry Grp Comp: 18 entries */

    for (uint32_t index = 0; index < 18; index++) {
        offset = dissect_t7_eobi_md_instrument_entry_grp_comp(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Md Instrument Entry Grp Comp */
static unsigned
dissect_t7_eobi_md_instrument_entry_grp_comp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = t7_eobi_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_t7_eobi_md_instrument_entry_grp_comp, &item, "Md Instrument Entry Grp Comp %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_md_instrument_entry_grp_comp, &item, "Md Instrument Entry Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_size(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_origin_type(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_type(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_trd_type(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_multi_leg_reporting_type(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_multi_leg_price_model(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_non_disclosed_trade_volume(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Instrument State Change */
static unsigned
dissect_t7_eobi_mass_instrument_state_change(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_instrument_scope_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_mass_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_mass_sold_out_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tes_security_mass_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_fragment(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_related_sym(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    /* Sec Mass Stat Grp Comp: 24 entries */

    for (uint32_t index = 0; index < 24; index++) {
        offset = dissect_t7_eobi_sec_mass_stat_grp_comp(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Sec Mass Stat Grp Comp */
static unsigned
dissect_t7_eobi_sec_mass_stat_grp_comp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = t7_eobi_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_t7_eobi_sec_mass_stat_grp_comp, &item, "Sec Mass Stat Grp Comp %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_sec_mass_stat_grp_comp, &item, "Sec Mass Stat Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_security_id(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_high_px(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_low_px(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_tes_security_status(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Add */
static unsigned
dissect_t7_eobi_order_add(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Details Comp */
static unsigned
dissect_t7_eobi_order_details_comp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_order_details_comp, &item, "Order Details Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_display_qty(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_side(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_hhi_indicator(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad5, tvb, offset, T7_EOBI_PAD_5_SIZE, T7_EOBI_PAD_5_ENCODING); } offset += T7_EOBI_PAD_5_SIZE;
    offset = parse_t7_eobi_price(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Delete */
static unsigned
dissect_t7_eobi_order_delete(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Mass Delete */
static unsigned
dissect_t7_eobi_order_mass_delete(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify */
static unsigned
dissect_t7_eobi_order_modify(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_prev_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_price_hhi_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Order Modify Same Prio */
static unsigned
dissect_t7_eobi_order_modify_same_prio(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp(tvb, pinfo, tree, offset);

    return offset;
}

/* Partial Order Execution */
static unsigned
dissect_t7_eobi_partial_order_execution(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_hhi_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Product State Change */
static unsigned
dissect_t7_eobi_product_state_change(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tes_trad_ses_status(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Product Summary */
static unsigned
dissect_t7_eobi_product_summary(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tes_trad_ses_status(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    return offset;
}

/* Quote Request */
static unsigned
dissect_t7_eobi_quote_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Order */
static unsigned
dissect_t7_eobi_snapshot_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_t7_eobi_order_details_comp(tvb, pinfo, tree, offset);

    return offset;
}

/* Tes Trade Report */
static unsigned
dissect_t7_eobi_tes_trade_report(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_multi_leg_reporting_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_multi_leg_price_model(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;
    offset = parse_t7_eobi_non_disclosed_trade_volume(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trans_bkd_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_number_of_buy_sides(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_number_of_sell_sides(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;

    return offset;
}

/* Top Of Book */
static unsigned
dissect_t7_eobi_top_of_book(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_size(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_size(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_number_of_buy_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_number_of_sell_orders(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;

    return offset;
}

/* Trade Report */
static unsigned
dissect_t7_eobi_trade_report(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    return offset;
}

/* Trade Reversal */
static unsigned
dissect_t7_eobi_trade_reversal(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_md_origin_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);

    /* Md Trade Entry Grp Comp: 18 entries */

    for (uint32_t index = 0; index < 18; index++) {
        offset = dissect_t7_eobi_md_trade_entry_grp_comp(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Md Trade Entry Grp Comp */
static unsigned
dissect_t7_eobi_md_trade_entry_grp_comp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = t7_eobi_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_t7_eobi_md_trade_entry_grp_comp, &item, "Md Trade Entry Grp Comp %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_md_trade_entry_grp_comp, &item, "Md Trade Entry Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_size(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_type(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Instrument Summary */
static unsigned
dissect_t7_eobi_instrument_summary_v131(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tot_no_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_high_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_low_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tes_security_status(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad5, tvb, offset, T7_EOBI_PAD_5_SIZE, T7_EOBI_PAD_5_ENCODING); } offset += T7_EOBI_PAD_5_SIZE;

    /* Md Instrument Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_instrument_entry_grp_comp_v131(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Md Instrument Entry Grp Comp */
static unsigned
dissect_t7_eobi_md_instrument_entry_grp_comp_v131(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = t7_eobi_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_t7_eobi_md_instrument_entry_grp_comp_v131, &item, "Md Instrument Entry Grp Comp %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_md_instrument_entry_grp_comp_v131, &item, "Md Instrument Entry Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_size(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_origin_type(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_type(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_trd_type(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_multi_leg_reporting_type(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_multi_leg_price_model(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_non_disclosed_trade_volume(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Trade Reversal */
static unsigned
dissect_t7_eobi_trade_reversal_v131(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_md_origin_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);

    /* Md Trade Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_trade_entry_grp_comp_v131(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Md Trade Entry Grp Comp */
static unsigned
dissect_t7_eobi_md_trade_entry_grp_comp_v131(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = t7_eobi_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_t7_eobi_md_trade_entry_grp_comp_v131, &item, "Md Trade Entry Grp Comp %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_md_trade_entry_grp_comp_v131, &item, "Md Trade Entry Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_size(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_type(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Add Complex Instrument V130 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v130(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_desc(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_quantity_scaling_factor(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_leg_ratio_multiplier(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_last_fragment(tvb, pinfo, tree, offset);

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v130(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Instrmt Leg Grp Comp */
static unsigned
dissect_t7_eobi_instrmt_leg_grp_comp_v130(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = t7_eobi_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_t7_eobi_instrmt_leg_grp_comp_v130, &item, "Instrmt Leg Grp Comp %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_instrmt_leg_grp_comp_v130, &item, "Instrmt Leg Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_leg_symbol(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_leg_security_id(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_leg_price(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_leg_ratio_qty(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_leg_security_type(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_leg_side(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Add Complex Instrument V121 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v121(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_desc(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_quantity_scaling_factor(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_leg_ratio_multiplier(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_last_fragment(tvb, pinfo, tree, offset);

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v130(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Add Flexible Instrument V121 */
static unsigned
dissect_t7_eobi_add_flexible_instrument_v121(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_desc(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_put_or_call(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exercise_style(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_settl_method(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_maturity_date(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_strike_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_opt_attribute(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;

    return offset;
}

/* Tes Trade Report V121 */
static unsigned
dissect_t7_eobi_tes_trade_report_v121(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_multi_leg_reporting_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_multi_leg_price_model(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;
    offset = parse_t7_eobi_non_disclosed_trade_volume(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Complex Instrument V120 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v120(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_desc(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_quantity_scaling_factor(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_leg_ratio_multiplier(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_last_fragment(tvb, pinfo, tree, offset);

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v130(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Add Flexible Instrument V120 */
static unsigned
dissect_t7_eobi_add_flexible_instrument_v120(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_desc(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_put_or_call(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exercise_style(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_settl_method(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_maturity_date(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_strike_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_opt_attribute(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;

    return offset;
}

/* Tes Trade Report V120 */
static unsigned
dissect_t7_eobi_tes_trade_report_v120(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_multi_leg_reporting_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_multi_leg_price_model(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;
    offset = parse_t7_eobi_non_disclosed_trade_volume(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Complex Instrument V111 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_desc(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_fragment(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_leg_ratio_multiplier(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v130(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Add Flexible Instrument V111 */
static unsigned
dissect_t7_eobi_add_flexible_instrument_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_desc(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_put_or_call(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exercise_style(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_settl_method(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_maturity_date(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_strike_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_opt_attribute(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;

    return offset;
}

/* Execution Summary V111 */
static unsigned
dissect_t7_eobi_execution_summary_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_hhi_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_cxl_qty(tvb, pinfo, tree, offset);

    return offset;
}

/* Tes Trade Report V111 */
static unsigned
dissect_t7_eobi_tes_trade_report_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_multi_leg_reporting_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_multi_leg_price_model(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;
    offset = parse_t7_eobi_non_disclosed_trade_volume(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Complex Instrument V110 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_desc(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_fragment(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_leg_ratio_multiplier(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v130(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Add Flexible Instrument V110 */
static unsigned
dissect_t7_eobi_add_flexible_instrument_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_desc(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_put_or_call(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exercise_style(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_settl_method(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_maturity_date(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_strike_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_opt_attribute(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;

    return offset;
}

/* Execution Summary V110 */
static unsigned
dissect_t7_eobi_execution_summary_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_hhi_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_cxl_qty(tvb, pinfo, tree, offset);

    return offset;
}

/* Tes Trade Report V110 */
static unsigned
dissect_t7_eobi_tes_trade_report_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_multi_leg_reporting_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_multi_leg_price_model(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;
    offset = parse_t7_eobi_non_disclosed_trade_volume(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Complex Instrument V101 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_leg_ratio_multiplier(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v130(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Execution Summary V101 */
static unsigned
dissect_t7_eobi_execution_summary_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_cxl_qty(tvb, pinfo, tree, offset);

    return offset;
}

/* Full Order Execution V101 */
static unsigned
dissect_t7_eobi_full_order_execution_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument State Change V101 */
static unsigned
dissect_t7_eobi_instrument_state_change_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_high_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_low_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Summary V101 */
static unsigned
dissect_t7_eobi_instrument_summary_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tot_no_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_high_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_low_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    /* Md Instrument Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_instrument_entry_grp_comp_v101(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Md Instrument Entry Grp Comp */
static unsigned
dissect_t7_eobi_md_instrument_entry_grp_comp_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = t7_eobi_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_t7_eobi_md_instrument_entry_grp_comp_v101, &item, "Md Instrument Entry Grp Comp %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_md_instrument_entry_grp_comp_v101, &item, "Md Instrument Entry Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_size(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_type(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Instrument State Change V101 */
static unsigned
dissect_t7_eobi_mass_instrument_state_change_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_instrument_scope_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_mass_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_mass_sold_out_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_fragment(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_related_sym(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    /* Sec Mass Stat Grp Comp: 24 entries */

    for (uint32_t index = 0; index < 24; index++) {
        offset = dissect_t7_eobi_sec_mass_stat_grp_comp_v101(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Sec Mass Stat Grp Comp */
static unsigned
dissect_t7_eobi_sec_mass_stat_grp_comp_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = t7_eobi_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_t7_eobi_sec_mass_stat_grp_comp_v101, &item, "Sec Mass Stat Grp Comp %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_sec_mass_stat_grp_comp_v101, &item, "Sec Mass Stat Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_security_id(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_high_px(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_low_px(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Add V101 */
static unsigned
dissect_t7_eobi_order_add_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Details Comp */
static unsigned
dissect_t7_eobi_order_details_comp_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_order_details_comp_v101, &item, "Order Details Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_display_qty(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_side(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;
    offset = parse_t7_eobi_price(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Delete V101 */
static unsigned
dissect_t7_eobi_order_delete_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify V101 */
static unsigned
dissect_t7_eobi_order_modify_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_prev_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify Same Prio V101 */
static unsigned
dissect_t7_eobi_order_modify_same_prio_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Partial Order Execution V101 */
static unsigned
dissect_t7_eobi_partial_order_execution_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Product State Change V101 */
static unsigned
dissect_t7_eobi_product_state_change_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Product Summary V101 */
static unsigned
dissect_t7_eobi_product_summary_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Snapshot Order V101 */
static unsigned
dissect_t7_eobi_snapshot_order_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Reversal V101 */
static unsigned
dissect_t7_eobi_trade_reversal_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    /* Md Trade Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_trade_entry_grp_comp_v131(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Add Complex Instrument V100 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_leg_ratio_multiplier(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v130(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Execution Summary V100 */
static unsigned
dissect_t7_eobi_execution_summary_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_cxl_qty(tvb, pinfo, tree, offset);

    return offset;
}

/* Full Order Execution V100 */
static unsigned
dissect_t7_eobi_full_order_execution_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument State Change V100 */
static unsigned
dissect_t7_eobi_instrument_state_change_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_high_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_low_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Summary V100 */
static unsigned
dissect_t7_eobi_instrument_summary_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tot_no_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_high_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_low_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    /* Md Instrument Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_instrument_entry_grp_comp_v101(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Mass Instrument State Change V100 */
static unsigned
dissect_t7_eobi_mass_instrument_state_change_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_instrument_scope_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_mass_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_mass_sold_out_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_fragment(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_related_sym(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    /* Sec Mass Stat Grp Comp: 24 entries */

    for (uint32_t index = 0; index < 24; index++) {
        offset = dissect_t7_eobi_sec_mass_stat_grp_comp_v101(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Order Add V100 */
static unsigned
dissect_t7_eobi_order_add_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete V100 */
static unsigned
dissect_t7_eobi_order_delete_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify V100 */
static unsigned
dissect_t7_eobi_order_modify_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_prev_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify Same Prio V100 */
static unsigned
dissect_t7_eobi_order_modify_same_prio_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Partial Order Execution V100 */
static unsigned
dissect_t7_eobi_partial_order_execution_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Product State Change V100 */
static unsigned
dissect_t7_eobi_product_state_change_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Product Summary V100 */
static unsigned
dissect_t7_eobi_product_summary_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Snapshot Order V100 */
static unsigned
dissect_t7_eobi_snapshot_order_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Reversal V100 */
static unsigned
dissect_t7_eobi_trade_reversal_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    /* Md Trade Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_trade_entry_grp_comp_v131(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Add Complex Instrument V91 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_leg_ratio_multiplier(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v130(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Execution Summary V91 */
static unsigned
dissect_t7_eobi_execution_summary_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_cxl_qty(tvb, pinfo, tree, offset);

    return offset;
}

/* Full Order Execution V91 */
static unsigned
dissect_t7_eobi_full_order_execution_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument State Change V91 */
static unsigned
dissect_t7_eobi_instrument_state_change_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Summary V91 */
static unsigned
dissect_t7_eobi_instrument_summary_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tot_no_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    /* Md Instrument Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_instrument_entry_grp_comp_v101(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Mass Instrument State Change V91 */
static unsigned
dissect_t7_eobi_mass_instrument_state_change_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_instrument_scope_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_mass_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_mass_sold_out_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_fragment(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_related_sym(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    /* Sec Mass Stat Grp Comp: 24 entries */

    for (uint32_t index = 0; index < 24; index++) {
        offset = dissect_t7_eobi_sec_mass_stat_grp_comp_v91(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Sec Mass Stat Grp Comp */
static unsigned
dissect_t7_eobi_sec_mass_stat_grp_comp_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = t7_eobi_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_t7_eobi_sec_mass_stat_grp_comp_v91, &item, "Sec Mass Stat Grp Comp %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_sec_mass_stat_grp_comp_v91, &item, "Sec Mass Stat Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_security_id(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Add V91 */
static unsigned
dissect_t7_eobi_order_add_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete V91 */
static unsigned
dissect_t7_eobi_order_delete_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify V91 */
static unsigned
dissect_t7_eobi_order_modify_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_prev_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify Same Prio V91 */
static unsigned
dissect_t7_eobi_order_modify_same_prio_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Partial Order Execution V91 */
static unsigned
dissect_t7_eobi_partial_order_execution_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Product State Change V91 */
static unsigned
dissect_t7_eobi_product_state_change_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Product Summary V91 */
static unsigned
dissect_t7_eobi_product_summary_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Snapshot Order V91 */
static unsigned
dissect_t7_eobi_snapshot_order_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Reversal V91 */
static unsigned
dissect_t7_eobi_trade_reversal_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    /* Md Trade Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_trade_entry_grp_comp_v131(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Add Complex Instrument V90 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_leg_ratio_multiplier(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v130(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Execution Summary V90 */
static unsigned
dissect_t7_eobi_execution_summary_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_cxl_qty(tvb, pinfo, tree, offset);

    return offset;
}

/* Full Order Execution V90 */
static unsigned
dissect_t7_eobi_full_order_execution_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument State Change V90 */
static unsigned
dissect_t7_eobi_instrument_state_change_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Summary V90 */
static unsigned
dissect_t7_eobi_instrument_summary_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tot_no_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    /* Md Instrument Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_instrument_entry_grp_comp_v101(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Mass Instrument State Change V90 */
static unsigned
dissect_t7_eobi_mass_instrument_state_change_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_instrument_scope_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_mass_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_mass_sold_out_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_fragment(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_related_sym(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    /* Sec Mass Stat Grp Comp: 24 entries */

    for (uint32_t index = 0; index < 24; index++) {
        offset = dissect_t7_eobi_sec_mass_stat_grp_comp_v91(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Order Add V90 */
static unsigned
dissect_t7_eobi_order_add_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete V90 */
static unsigned
dissect_t7_eobi_order_delete_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify V90 */
static unsigned
dissect_t7_eobi_order_modify_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_prev_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify Same Prio V90 */
static unsigned
dissect_t7_eobi_order_modify_same_prio_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Partial Order Execution V90 */
static unsigned
dissect_t7_eobi_partial_order_execution_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Product State Change V90 */
static unsigned
dissect_t7_eobi_product_state_change_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Product Summary V90 */
static unsigned
dissect_t7_eobi_product_summary_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Snapshot Order V90 */
static unsigned
dissect_t7_eobi_snapshot_order_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Reversal V90 */
static unsigned
dissect_t7_eobi_trade_reversal_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    /* Md Trade Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_trade_entry_grp_comp_v131(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Add Complex Instrument V81 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v130(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Execution Summary V81 */
static unsigned
dissect_t7_eobi_execution_summary_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_cxl_qty(tvb, pinfo, tree, offset);

    return offset;
}

/* Full Order Execution V81 */
static unsigned
dissect_t7_eobi_full_order_execution_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument State Change V81 */
static unsigned
dissect_t7_eobi_instrument_state_change_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Summary V81 */
static unsigned
dissect_t7_eobi_instrument_summary_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tot_no_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    /* Md Instrument Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_instrument_entry_grp_comp_v101(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Mass Instrument State Change V81 */
static unsigned
dissect_t7_eobi_mass_instrument_state_change_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_instrument_scope_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_mass_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_mass_sold_out_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_fragment(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_related_sym(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    /* Sec Mass Stat Grp Comp: 24 entries */

    for (uint32_t index = 0; index < 24; index++) {
        offset = dissect_t7_eobi_sec_mass_stat_grp_comp_v91(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Order Add V81 */
static unsigned
dissect_t7_eobi_order_add_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete V81 */
static unsigned
dissect_t7_eobi_order_delete_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify V81 */
static unsigned
dissect_t7_eobi_order_modify_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_prev_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify Same Prio V81 */
static unsigned
dissect_t7_eobi_order_modify_same_prio_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Partial Order Execution V81 */
static unsigned
dissect_t7_eobi_partial_order_execution_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Product State Change V81 */
static unsigned
dissect_t7_eobi_product_state_change_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Product Summary V81 */
static unsigned
dissect_t7_eobi_product_summary_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Snapshot Order V81 */
static unsigned
dissect_t7_eobi_snapshot_order_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Top Of Book V81 */
static unsigned
dissect_t7_eobi_top_of_book_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_size(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_size(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Reversal V81 */
static unsigned
dissect_t7_eobi_trade_reversal_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    /* Md Trade Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_trade_entry_grp_comp_v131(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Add Complex Instrument V80 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v130(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Execution Summary V80 */
static unsigned
dissect_t7_eobi_execution_summary_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_cxl_qty(tvb, pinfo, tree, offset);

    return offset;
}

/* Full Order Execution V80 */
static unsigned
dissect_t7_eobi_full_order_execution_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument State Change V80 */
static unsigned
dissect_t7_eobi_instrument_state_change_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Summary V80 */
static unsigned
dissect_t7_eobi_instrument_summary_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tot_no_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    /* Md Instrument Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_instrument_entry_grp_comp_v80(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Md Instrument Entry Grp Comp */
static unsigned
dissect_t7_eobi_md_instrument_entry_grp_comp_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = t7_eobi_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_t7_eobi_md_instrument_entry_grp_comp_v80, &item, "Md Instrument Entry Grp Comp %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_md_instrument_entry_grp_comp_v80, &item, "Md Instrument Entry Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_size(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_type(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Instrument State Change V80 */
static unsigned
dissect_t7_eobi_mass_instrument_state_change_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_instrument_scope_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_mass_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_mass_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_mass_sold_out_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_fragment(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_related_sym(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    /* Sec Mass Stat Grp Comp: 24 entries */

    for (uint32_t index = 0; index < 24; index++) {
        offset = dissect_t7_eobi_sec_mass_stat_grp_comp_v91(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Order Add V80 */
static unsigned
dissect_t7_eobi_order_add_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete V80 */
static unsigned
dissect_t7_eobi_order_delete_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify V80 */
static unsigned
dissect_t7_eobi_order_modify_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_prev_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify Same Prio V80 */
static unsigned
dissect_t7_eobi_order_modify_same_prio_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Partial Order Execution V80 */
static unsigned
dissect_t7_eobi_partial_order_execution_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Product State Change V80 */
static unsigned
dissect_t7_eobi_product_state_change_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Product Summary V80 */
static unsigned
dissect_t7_eobi_product_summary_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Snapshot Order V80 */
static unsigned
dissect_t7_eobi_snapshot_order_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Top Of Book V80 */
static unsigned
dissect_t7_eobi_top_of_book_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_size(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_size(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Report V80 */
static unsigned
dissect_t7_eobi_trade_report_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Reversal V80 */
static unsigned
dissect_t7_eobi_trade_reversal_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);

    /* Md Trade Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_trade_entry_grp_comp_v131(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Add Complex Instrument V71 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v130(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Execution Summary V71 */
static unsigned
dissect_t7_eobi_execution_summary_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_cxl_qty(tvb, pinfo, tree, offset);

    return offset;
}

/* Full Order Execution V71 */
static unsigned
dissect_t7_eobi_full_order_execution_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument State Change V71 */
static unsigned
dissect_t7_eobi_instrument_state_change_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Summary V71 */
static unsigned
dissect_t7_eobi_instrument_summary_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tot_no_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    /* Md Instrument Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_instrument_entry_grp_comp_v80(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Order Add V71 */
static unsigned
dissect_t7_eobi_order_add_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete V71 */
static unsigned
dissect_t7_eobi_order_delete_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify V71 */
static unsigned
dissect_t7_eobi_order_modify_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_prev_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify Same Prio V71 */
static unsigned
dissect_t7_eobi_order_modify_same_prio_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Partial Order Execution V71 */
static unsigned
dissect_t7_eobi_partial_order_execution_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Product State Change V71 */
static unsigned
dissect_t7_eobi_product_state_change_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Product Summary V71 */
static unsigned
dissect_t7_eobi_product_summary_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Snapshot Order V71 */
static unsigned
dissect_t7_eobi_snapshot_order_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Top Of Book V71 */
static unsigned
dissect_t7_eobi_top_of_book_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_size(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_size(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Report V71 */
static unsigned
dissect_t7_eobi_trade_report_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Reversal V71 */
static unsigned
dissect_t7_eobi_trade_reversal_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);

    /* Md Trade Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_trade_entry_grp_comp_v131(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Add Complex Instrument V70 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v70(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Instrmt Leg Grp Comp */
static unsigned
dissect_t7_eobi_instrmt_leg_grp_comp_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = t7_eobi_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_t7_eobi_instrmt_leg_grp_comp_v70, &item, "Instrmt Leg Grp Comp %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_instrmt_leg_grp_comp_v70, &item, "Instrmt Leg Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_leg_symbol(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_leg_security_id(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_leg_ratio_qty(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_leg_side(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Auction Bbo V70 */
static unsigned
dissect_t7_eobi_auction_bbo_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_size(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_size(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_potential_security_trading_event(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Execution Summary V70 */
static unsigned
dissect_t7_eobi_execution_summary_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty_v70(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_cxl_qty(tvb, pinfo, tree, offset);

    return offset;
}

/* Full Order Execution V70 */
static unsigned
dissect_t7_eobi_full_order_execution_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument State Change V70 */
static unsigned
dissect_t7_eobi_instrument_state_change_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Summary V70 */
static unsigned
dissect_t7_eobi_instrument_summary_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tot_no_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_sold_out_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    /* Md Instrument Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_instrument_entry_grp_comp_v80(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Order Add V70 */
static unsigned
dissect_t7_eobi_order_add_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete V70 */
static unsigned
dissect_t7_eobi_order_delete_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify V70 */
static unsigned
dissect_t7_eobi_order_modify_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_prev_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify Same Prio V70 */
static unsigned
dissect_t7_eobi_order_modify_same_prio_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Partial Order Execution V70 */
static unsigned
dissect_t7_eobi_partial_order_execution_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Product State Change V70 */
static unsigned
dissect_t7_eobi_product_state_change_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Product Summary V70 */
static unsigned
dissect_t7_eobi_product_summary_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Snapshot Order V70 */
static unsigned
dissect_t7_eobi_snapshot_order_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_t7_eobi_order_details_comp_v101(tvb, pinfo, tree, offset);

    return offset;
}

/* Top Of Book V70 */
static unsigned
dissect_t7_eobi_top_of_book_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_size(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_size(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Report V70 */
static unsigned
dissect_t7_eobi_trade_report_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Reversal V70 */
static unsigned
dissect_t7_eobi_trade_reversal_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);

    /* Md Trade Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_trade_entry_grp_comp_v131(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Add Complex Instrument V61 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v70(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Auction Bbo V61 */
static unsigned
dissect_t7_eobi_auction_bbo_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_size_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_size_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_potential_security_trading_event(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Auction Clearing Price V61 */
static unsigned
dissect_t7_eobi_auction_clearing_price_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_imbalance_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_potential_security_trading_event(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    return offset;
}

/* Cross Request V61 */
static unsigned
dissect_t7_eobi_cross_request_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Execution Summary V61 */
static unsigned
dissect_t7_eobi_execution_summary_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_cxl_qty_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Full Order Execution V61 */
static unsigned
dissect_t7_eobi_full_order_execution_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad5, tvb, offset, T7_EOBI_PAD_5_SIZE, T7_EOBI_PAD_5_ENCODING); } offset += T7_EOBI_PAD_5_SIZE;
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument State Change V61 */
static unsigned
dissect_t7_eobi_instrument_state_change_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Summary V61 */
static unsigned
dissect_t7_eobi_instrument_summary_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tot_no_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);

    /* Md Instrument Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_instrument_entry_grp_comp_v61(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Md Instrument Entry Grp Comp */
static unsigned
dissect_t7_eobi_md_instrument_entry_grp_comp_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = t7_eobi_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_t7_eobi_md_instrument_entry_grp_comp_v61, &item, "Md Instrument Entry Grp Comp %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_md_instrument_entry_grp_comp_v61, &item, "Md Instrument Entry Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_size_v61(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_type(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Add V61 */
static unsigned
dissect_t7_eobi_order_add_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Details Comp */
static unsigned
dissect_t7_eobi_order_details_comp_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_order_details_comp_v61, &item, "Order Details Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_display_qty_v61(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_side(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_price(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Delete V61 */
static unsigned
dissect_t7_eobi_order_delete_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify V61 */
static unsigned
dissect_t7_eobi_order_modify_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_prev_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify Same Prio V61 */
static unsigned
dissect_t7_eobi_order_modify_same_prio_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Partial Order Execution V61 */
static unsigned
dissect_t7_eobi_partial_order_execution_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad5, tvb, offset, T7_EOBI_PAD_5_SIZE, T7_EOBI_PAD_5_ENCODING); } offset += T7_EOBI_PAD_5_SIZE;
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Product State Change V61 */
static unsigned
dissect_t7_eobi_product_state_change_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Product Summary V61 */
static unsigned
dissect_t7_eobi_product_summary_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Quote Request V61 */
static unsigned
dissect_t7_eobi_quote_request_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Order V61 */
static unsigned
dissect_t7_eobi_snapshot_order_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Top Of Book V61 */
static unsigned
dissect_t7_eobi_top_of_book_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Report V61 */
static unsigned
dissect_t7_eobi_trade_report_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;

    return offset;
}

/* Trade Reversal V61 */
static unsigned
dissect_t7_eobi_trade_reversal_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);

    /* Md Trade Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_trade_entry_grp_comp_v61(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Md Trade Entry Grp Comp */
static unsigned
dissect_t7_eobi_md_trade_entry_grp_comp_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = t7_eobi_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_t7_eobi_md_trade_entry_grp_comp_v61, &item, "Md Trade Entry Grp Comp %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_md_trade_entry_grp_comp_v61, &item, "Md Trade Entry Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_size_v61(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_type(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Add Complex Instrument V60 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v70(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Auction Bbo V60 */
static unsigned
dissect_t7_eobi_auction_bbo_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_size_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_size_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_potential_security_trading_event(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Auction Clearing Price V60 */
static unsigned
dissect_t7_eobi_auction_clearing_price_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_imbalance_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_potential_security_trading_event(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    return offset;
}

/* Cross Request V60 */
static unsigned
dissect_t7_eobi_cross_request_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Execution Summary V60 */
static unsigned
dissect_t7_eobi_execution_summary_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_cxl_qty_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Full Order Execution V60 */
static unsigned
dissect_t7_eobi_full_order_execution_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad5, tvb, offset, T7_EOBI_PAD_5_SIZE, T7_EOBI_PAD_5_ENCODING); } offset += T7_EOBI_PAD_5_SIZE;
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument State Change V60 */
static unsigned
dissect_t7_eobi_instrument_state_change_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Summary V60 */
static unsigned
dissect_t7_eobi_instrument_summary_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tot_no_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);

    /* Md Instrument Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_instrument_entry_grp_comp_v61(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Order Add V60 */
static unsigned
dissect_t7_eobi_order_add_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete V60 */
static unsigned
dissect_t7_eobi_order_delete_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify V60 */
static unsigned
dissect_t7_eobi_order_modify_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_prev_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify Same Prio V60 */
static unsigned
dissect_t7_eobi_order_modify_same_prio_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Partial Order Execution V60 */
static unsigned
dissect_t7_eobi_partial_order_execution_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad5, tvb, offset, T7_EOBI_PAD_5_SIZE, T7_EOBI_PAD_5_ENCODING); } offset += T7_EOBI_PAD_5_SIZE;
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Product State Change V60 */
static unsigned
dissect_t7_eobi_product_state_change_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Product Summary V60 */
static unsigned
dissect_t7_eobi_product_summary_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_market_condition(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Quote Request V60 */
static unsigned
dissect_t7_eobi_quote_request_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Order V60 */
static unsigned
dissect_t7_eobi_snapshot_order_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Top Of Book V60 */
static unsigned
dissect_t7_eobi_top_of_book_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Report V60 */
static unsigned
dissect_t7_eobi_trade_report_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_algorithmic_trade_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;

    return offset;
}

/* Trade Reversal V60 */
static unsigned
dissect_t7_eobi_trade_reversal_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);

    /* Md Trade Entry Grp Comp: 15 entries */

    for (uint32_t index = 0; index < 15; index++) {
        offset = dissect_t7_eobi_md_trade_entry_grp_comp_v61(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Add Complex Instrument V50 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v70(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Auction Bbo V50 */
static unsigned
dissect_t7_eobi_auction_bbo_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_size_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_size_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_potential_security_trading_event(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Auction Clearing Price V50 */
static unsigned
dissect_t7_eobi_auction_clearing_price_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_imbalance_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_potential_security_trading_event(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    return offset;
}

/* Cross Request V50 */
static unsigned
dissect_t7_eobi_cross_request_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Execution Summary V50 */
static unsigned
dissect_t7_eobi_execution_summary_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_cxl_qty_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Full Order Execution V50 */
static unsigned
dissect_t7_eobi_full_order_execution_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument State Change V50 */
static unsigned
dissect_t7_eobi_instrument_state_change_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Summary V50 */
static unsigned
dissect_t7_eobi_instrument_summary_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tot_no_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;

    /* Md Instrument Entry Grp Comp: 11 entries */

    for (uint32_t index = 0; index < 11; index++) {
        offset = dissect_t7_eobi_md_instrument_entry_grp_comp_v50(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Md Instrument Entry Grp Comp */
static unsigned
dissect_t7_eobi_md_instrument_entry_grp_comp_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = t7_eobi_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_t7_eobi_md_instrument_entry_grp_comp_v50, &item, "Md Instrument Entry Grp Comp %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_md_instrument_entry_grp_comp_v50, &item, "Md Instrument Entry Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_size_v61(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_type(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Add V50 */
static unsigned
dissect_t7_eobi_order_add_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete V50 */
static unsigned
dissect_t7_eobi_order_delete_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify V50 */
static unsigned
dissect_t7_eobi_order_modify_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_prev_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify Same Prio V50 */
static unsigned
dissect_t7_eobi_order_modify_same_prio_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Partial Order Execution V50 */
static unsigned
dissect_t7_eobi_partial_order_execution_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Product State Change V50 */
static unsigned
dissect_t7_eobi_product_state_change_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Product Summary V50 */
static unsigned
dissect_t7_eobi_product_summary_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Quote Request V50 */
static unsigned
dissect_t7_eobi_quote_request_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Order V50 */
static unsigned
dissect_t7_eobi_snapshot_order_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Top Of Book V50 */
static unsigned
dissect_t7_eobi_top_of_book_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Report V50 */
static unsigned
dissect_t7_eobi_trade_report_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_sub_type(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    return offset;
}

/* Trade Reversal V50 */
static unsigned
dissect_t7_eobi_trade_reversal_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    /* Md Trade Entry Grp Comp: 11 entries */

    for (uint32_t index = 0; index < 11; index++) {
        offset = dissect_t7_eobi_md_trade_entry_grp_comp_v50(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Md Trade Entry Grp Comp */
static unsigned
dissect_t7_eobi_md_trade_entry_grp_comp_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = t7_eobi_pref_show_indexes
            ? proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_t7_eobi_md_trade_entry_grp_comp_v50, &item, "Md Trade Entry Grp Comp %u", index)
            : proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_md_trade_entry_grp_comp_v50, &item, "Md Trade Entry Grp Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_md_entry_px(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_size_v61(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_md_entry_type(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Add Complex Instrument V40 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v70(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Auction Bbo V40 */
static unsigned
dissect_t7_eobi_auction_bbo_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_size_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_size_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_potential_security_trading_event(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    return offset;
}

/* Auction Clearing Price V40 */
static unsigned
dissect_t7_eobi_auction_clearing_price_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_imbalance_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_potential_security_trading_event(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    return offset;
}

/* Cross Request V40 */
static unsigned
dissect_t7_eobi_cross_request_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Execution Summary V40 */
static unsigned
dissect_t7_eobi_execution_summary_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_cxl_qty_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Full Order Execution V40 */
static unsigned
dissect_t7_eobi_full_order_execution_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument State Change V40 */
static unsigned
dissect_t7_eobi_instrument_state_change_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Summary V40 */
static unsigned
dissect_t7_eobi_instrument_summary_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tot_no_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_event(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;

    /* Md Instrument Entry Grp Comp: 11 entries */

    for (uint32_t index = 0; index < 11; index++) {
        offset = dissect_t7_eobi_md_instrument_entry_grp_comp_v50(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Order Add V40 */
static unsigned
dissect_t7_eobi_order_add_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete V40 */
static unsigned
dissect_t7_eobi_order_delete_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify V40 */
static unsigned
dissect_t7_eobi_order_modify_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_prev_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify Same Prio V40 */
static unsigned
dissect_t7_eobi_order_modify_same_prio_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Partial Order Execution V40 */
static unsigned
dissect_t7_eobi_partial_order_execution_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_ord_type(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Product State Change V40 */
static unsigned
dissect_t7_eobi_product_state_change_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Product Summary V40 */
static unsigned
dissect_t7_eobi_product_summary_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Quote Request V40 */
static unsigned
dissect_t7_eobi_quote_request_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Order V40 */
static unsigned
dissect_t7_eobi_snapshot_order_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_t7_eobi_order_details_comp_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Top Of Book V40 */
static unsigned
dissect_t7_eobi_top_of_book_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Report V40 */
static unsigned
dissect_t7_eobi_trade_report_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_sub_type(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    return offset;
}

/* Trade Reversal V40 */
static unsigned
dissect_t7_eobi_trade_reversal_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    /* Md Trade Entry Grp Comp: 11 entries */

    for (uint32_t index = 0; index < 11; index++) {
        offset = dissect_t7_eobi_md_trade_entry_grp_comp_v50(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Add Complex Instrument V30 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v70(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Auction Bbo V30 */
static unsigned
dissect_t7_eobi_auction_bbo_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Auction Clearing Price V30 */
static unsigned
dissect_t7_eobi_auction_clearing_price_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Cross Request V30 */
static unsigned
dissect_t7_eobi_cross_request_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Execution Summary V30 */
static unsigned
dissect_t7_eobi_execution_summary_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_timestamp(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_cxl_qty_v61(tvb, pinfo, tree, offset);

    return offset;
}

/* Full Order Execution V30 */
static unsigned
dissect_t7_eobi_full_order_execution_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument State Change V30 */
static unsigned
dissect_t7_eobi_instrument_state_change_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad5, tvb, offset, T7_EOBI_PAD_5_SIZE, T7_EOBI_PAD_5_ENCODING); } offset += T7_EOBI_PAD_5_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Summary V30 */
static unsigned
dissect_t7_eobi_instrument_summary_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tot_no_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;

    /* Md Instrument Entry Grp Comp: 11 entries */

    for (uint32_t index = 0; index < 11; index++) {
        offset = dissect_t7_eobi_md_instrument_entry_grp_comp_v50(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Order Add V30 */
static unsigned
dissect_t7_eobi_order_add_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v30(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Details Comp */
static unsigned
dissect_t7_eobi_order_details_comp_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_order_details_comp_v30, &item, "Order Details Comp");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_display_qty_v61(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_side(tvb, pinfo, group, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(group, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_price(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Delete V30 */
static unsigned
dissect_t7_eobi_order_delete_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v30(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify V30 */
static unsigned
dissect_t7_eobi_order_modify_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_prev_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v30(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify Same Prio V30 */
static unsigned
dissect_t7_eobi_order_modify_same_prio_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v30(tvb, pinfo, tree, offset);

    return offset;
}

/* Partial Order Execution V30 */
static unsigned
dissect_t7_eobi_partial_order_execution_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Product State Change V30 */
static unsigned
dissect_t7_eobi_product_state_change_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Product Summary V30 */
static unsigned
dissect_t7_eobi_product_summary_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Quote Request V30 */
static unsigned
dissect_t7_eobi_quote_request_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Order V30 */
static unsigned
dissect_t7_eobi_snapshot_order_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_t7_eobi_order_details_comp_v30(tvb, pinfo, tree, offset);

    return offset;
}

/* Top Of Book V30 */
static unsigned
dissect_t7_eobi_top_of_book_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Report V30 */
static unsigned
dissect_t7_eobi_trade_report_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_sub_type(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    return offset;
}

/* Trade Reversal V30 */
static unsigned
dissect_t7_eobi_trade_reversal_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    /* Md Trade Entry Grp Comp: 11 entries */

    for (uint32_t index = 0; index < 11; index++) {
        offset = dissect_t7_eobi_md_trade_entry_grp_comp_v50(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Add Complex Instrument V25 */
static unsigned
dissect_t7_eobi_add_complex_instrument_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_sub_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_product_complex(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_implied_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_legs(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad1, tvb, offset, T7_EOBI_PAD_1_SIZE, T7_EOBI_PAD_1_ENCODING); } offset += T7_EOBI_PAD_1_SIZE;

    /* Instrmt Leg Grp Comp: 20 entries */

    for (uint32_t index = 0; index < 20; index++) {
        offset = dissect_t7_eobi_instrmt_leg_grp_comp_v70(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Auction Bbo V25 */
static unsigned
dissect_t7_eobi_auction_bbo_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Auction Clearing Price V25 */
static unsigned
dissect_t7_eobi_auction_clearing_price_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Cross Request V25 */
static unsigned
dissect_t7_eobi_cross_request_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Execution Summary V25 */
static unsigned
dissect_t7_eobi_execution_summary_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_timestamp(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_request_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_aggressor_side(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trade_condition_v80(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_resting_hidden_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;

    return offset;
}

/* Full Order Execution V25 */
static unsigned
dissect_t7_eobi_full_order_execution_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument State Change V25 */
static unsigned
dissect_t7_eobi_instrument_state_change_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad5, tvb, offset, T7_EOBI_PAD_5_SIZE, T7_EOBI_PAD_5_ENCODING); } offset += T7_EOBI_PAD_5_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Summary V25 */
static unsigned
dissect_t7_eobi_instrument_summary_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_update_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_tot_no_orders(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_trading_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad2, tvb, offset, T7_EOBI_PAD_2_SIZE, T7_EOBI_PAD_2_ENCODING); } offset += T7_EOBI_PAD_2_SIZE;

    /* Md Instrument Entry Grp Comp: 11 entries */

    for (uint32_t index = 0; index < 11; index++) {
        offset = dissect_t7_eobi_md_instrument_entry_grp_comp_v50(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Order Add V25 */
static unsigned
dissect_t7_eobi_order_add_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v30(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete V25 */
static unsigned
dissect_t7_eobi_order_delete_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v30(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify V25 */
static unsigned
dissect_t7_eobi_order_modify_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_prev_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v30(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Modify Same Prio V25 */
static unsigned
dissect_t7_eobi_order_modify_same_prio_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trd_reg_ts_time_in(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_prev_display_qty_v61(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = dissect_t7_eobi_order_details_comp_v30(tvb, pinfo, tree, offset);

    return offset;
}

/* Partial Order Execution V25 */
static unsigned
dissect_t7_eobi_partial_order_execution_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;
    offset = parse_t7_eobi_price(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_time_priority(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Product State Change V25 */
static unsigned
dissect_t7_eobi_product_state_change_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Product Summary V25 */
static unsigned
dissect_t7_eobi_product_summary_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_last_msg_seq_num_processed(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trading_session_sub_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trad_ses_status(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_fast_market_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Quote Request V25 */
static unsigned
dissect_t7_eobi_quote_request_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_side(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad3, tvb, offset, T7_EOBI_PAD_3_SIZE, T7_EOBI_PAD_3_ENCODING); } offset += T7_EOBI_PAD_3_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Order V25 */
static unsigned
dissect_t7_eobi_snapshot_order_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_t7_eobi_order_details_comp_v30(tvb, pinfo, tree, offset);

    return offset;
}

/* Top Of Book V25 */
static unsigned
dissect_t7_eobi_top_of_book_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_bid_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_offer_px(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Report V25 */
static unsigned
dissect_t7_eobi_trade_report_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_type(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_match_sub_type(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad6, tvb, offset, T7_EOBI_PAD_6_SIZE, T7_EOBI_PAD_6_ENCODING); } offset += T7_EOBI_PAD_6_SIZE;

    return offset;
}

/* Trade Reversal V25 */
static unsigned
dissect_t7_eobi_trade_reversal_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_t7_eobi_security_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_match_id(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_qty_v61(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_last_px(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_trd_reg_ts_execution_time(tvb, pinfo, tree, offset);
    offset = parse_t7_eobi_no_md_entries(tvb, pinfo, tree, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(tree, hf_t7_eobi_pad7, tvb, offset, T7_EOBI_PAD_7_SIZE, T7_EOBI_PAD_7_ENCODING); } offset += T7_EOBI_PAD_7_SIZE;

    /* Md Trade Entry Grp Comp: 11 entries */

    for (uint32_t index = 0; index < 11; index++) {
        offset = dissect_t7_eobi_md_trade_entry_grp_comp_v50(tvb, pinfo, tree, offset, index + 1);
    }

    return offset;
}

/* Eobi Header */
static unsigned
dissect_t7_eobi_eobi_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (t7_eobi_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_t7_eobi_eobi_header, &item, "Eobi Header");
    }

    unsigned start = offset;

    offset = parse_t7_eobi_body_len(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_template_id(tvb, pinfo, group, offset);
    offset = parse_t7_eobi_msg_seq_num(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/*
 * T7 Eobi Parse Trees, a dispatch per distinct branch definition
 */

static const value_string t7_eobi_messages[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT, "Add Flexible Instrument" },
    { T7_EOBI_TEMPLATE_ID_ADD_SCALED_SIMPLE_INSTRUMENT, "Add Scaled Simple Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE, "Mass Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT, "Tes Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT:
        return dissect_t7_eobi_add_flexible_instrument(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ADD_SCALED_SIMPLE_INSTRUMENT:
        return dissect_t7_eobi_add_scaled_simple_instrument(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_mass_instrument_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT:
        return dissect_t7_eobi_tes_trade_report(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v131[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT, "Add Flexible Instrument" },
    { T7_EOBI_TEMPLATE_ID_ADD_SCALED_SIMPLE_INSTRUMENT, "Add Scaled Simple Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE, "Mass Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT, "Tes Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v131(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT:
        return dissect_t7_eobi_add_flexible_instrument(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ADD_SCALED_SIMPLE_INSTRUMENT:
        return dissect_t7_eobi_add_scaled_simple_instrument(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v131(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_mass_instrument_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT:
        return dissect_t7_eobi_tes_trade_report(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v131(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v130[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT, "Add Flexible Instrument" },
    { T7_EOBI_TEMPLATE_ID_ADD_SCALED_SIMPLE_INSTRUMENT, "Add Scaled Simple Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE, "Mass Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT, "Tes Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v130(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v130(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT:
        return dissect_t7_eobi_add_flexible_instrument(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ADD_SCALED_SIMPLE_INSTRUMENT:
        return dissect_t7_eobi_add_scaled_simple_instrument(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v131(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_mass_instrument_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT:
        return dissect_t7_eobi_tes_trade_report(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v131(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v121[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT, "Add Flexible Instrument" },
    { T7_EOBI_TEMPLATE_ID_ADD_SCALED_SIMPLE_INSTRUMENT, "Add Scaled Simple Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE, "Mass Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT, "Tes Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v121(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v121(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT:
        return dissect_t7_eobi_add_flexible_instrument_v121(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ADD_SCALED_SIMPLE_INSTRUMENT:
        return dissect_t7_eobi_add_scaled_simple_instrument(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v131(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_mass_instrument_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT:
        return dissect_t7_eobi_tes_trade_report_v121(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v131(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v120[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT, "Add Flexible Instrument" },
    { T7_EOBI_TEMPLATE_ID_ADD_SCALED_SIMPLE_INSTRUMENT, "Add Scaled Simple Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE, "Mass Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT, "Tes Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v120(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v120(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT:
        return dissect_t7_eobi_add_flexible_instrument_v120(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ADD_SCALED_SIMPLE_INSTRUMENT:
        return dissect_t7_eobi_add_scaled_simple_instrument(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v131(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_mass_instrument_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT:
        return dissect_t7_eobi_tes_trade_report_v120(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v131(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v111[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT, "Add Flexible Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE, "Mass Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT, "Tes Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v111(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v111(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT:
        return dissect_t7_eobi_add_flexible_instrument_v111(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary_v111(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v131(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_mass_instrument_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT:
        return dissect_t7_eobi_tes_trade_report_v111(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v131(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v110[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT, "Add Flexible Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE, "Mass Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT, "Tes Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v110(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v110(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT:
        return dissect_t7_eobi_add_flexible_instrument_v110(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary_v110(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v131(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_mass_instrument_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT:
        return dissect_t7_eobi_tes_trade_report_v110(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v131(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v101[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE, "Mass Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v101(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v101(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary_v101(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution_v101(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change_v101(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v101(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_mass_instrument_state_change_v101(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add_v101(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete_v101(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify_v101(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio_v101(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution_v101(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change_v101(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary_v101(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order_v101(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v101(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v100[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE, "Mass Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v100(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v100(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary_v100(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution_v100(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change_v100(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v100(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_mass_instrument_state_change_v100(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add_v100(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete_v100(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify_v100(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio_v100(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution_v100(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change_v100(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary_v100(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order_v100(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v100(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v91[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE, "Mass Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v91(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v91(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary_v91(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution_v91(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change_v91(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v91(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_mass_instrument_state_change_v91(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add_v91(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete_v91(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify_v91(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio_v91(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution_v91(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change_v91(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary_v91(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order_v91(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v91(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v90[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE, "Mass Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v90(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary_v90(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution_v90(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change_v90(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v90(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_mass_instrument_state_change_v90(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add_v90(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete_v90(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify_v90(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio_v90(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution_v90(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change_v90(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary_v90(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order_v90(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v90(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v81[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE, "Mass Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v81(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v81(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary_v81(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution_v81(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change_v81(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v81(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_mass_instrument_state_change_v81(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add_v81(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete_v81(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify_v81(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio_v81(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution_v81(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change_v81(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary_v81(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order_v81(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book_v81(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v81(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v80[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE, "Mass Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v80(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v80(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary_v80(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution_v80(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change_v80(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v80(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_mass_instrument_state_change_v80(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add_v80(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete_v80(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify_v80(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio_v80(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution_v80(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change_v80(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary_v80(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order_v80(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book_v80(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report_v80(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v80(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v71[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v71(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v71(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary_v71(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution_v71(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change_v71(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v71(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add_v71(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete_v71(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify_v71(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio_v71(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution_v71(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change_v71(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary_v71(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order_v71(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book_v71(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report_v71(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v71(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v70[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v70(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v70(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo_v70(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary_v70(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution_v70(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change_v70(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v70(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add_v70(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete_v70(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify_v70(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio_v70(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution_v70(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change_v70(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary_v70(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order_v70(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book_v70(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report_v70(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v70(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v61[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v61(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report_v61(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v61(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v60[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v60(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report_v60(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v60(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v50[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v50(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report_v50(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v50(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v40[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report_v40(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v40(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v30[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report_v30(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v30(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string t7_eobi_messages_v25[] = {
    { T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT, "Add Complex Instrument" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_BBO, "Auction Bbo" },
    { T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE, "Auction Clearing Price" },
    { T7_EOBI_TEMPLATE_ID_CROSS_REQUEST, "Cross Request" },
    { T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY, "Execution Summary" },
    { T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION, "Full Order Execution" },
    { T7_EOBI_TEMPLATE_ID_HEARTBEAT, "Heartbeat" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE, "Instrument State Change" },
    { T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY, "Instrument Summary" },
    { T7_EOBI_TEMPLATE_ID_ORDER_ADD, "Order Add" },
    { T7_EOBI_TEMPLATE_ID_ORDER_DELETE, "Order Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE, "Order Mass Delete" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY, "Order Modify" },
    { T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO, "Order Modify Same Prio" },
    { T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION, "Partial Order Execution" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE, "Product State Change" },
    { T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY, "Product Summary" },
    { T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST, "Quote Request" },
    { T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER, "Snapshot Order" },
    { T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK, "Top Of Book" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REPORT, "Trade Report" },
    { T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL, "Trade Reversal" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_t7_eobi_payload_v25(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return dissect_t7_eobi_add_complex_instrument_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return dissect_t7_eobi_auction_bbo_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return dissect_t7_eobi_auction_clearing_price_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return dissect_t7_eobi_cross_request_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return dissect_t7_eobi_execution_summary_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return dissect_t7_eobi_full_order_execution_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return dissect_t7_eobi_heartbeat(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return dissect_t7_eobi_instrument_state_change_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return dissect_t7_eobi_instrument_summary_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return dissect_t7_eobi_order_add_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_t7_eobi_order_delete_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return dissect_t7_eobi_order_mass_delete(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return dissect_t7_eobi_order_modify_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return dissect_t7_eobi_order_modify_same_prio_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return dissect_t7_eobi_partial_order_execution_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return dissect_t7_eobi_product_state_change_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return dissect_t7_eobi_product_summary_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return dissect_t7_eobi_quote_request_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return dissect_t7_eobi_snapshot_order_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return dissect_t7_eobi_top_of_book_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return dissect_t7_eobi_trade_report_v25(tvb, pinfo, tree, offset);
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return dissect_t7_eobi_trade_reversal_v25(tvb, pinfo, tree, offset);
    }

    return offset;
}

/* Show preference of the dispatched message */
static bool
t7_eobi_show(uint32_t template_id)
{
    switch (template_id) {
    case T7_EOBI_TEMPLATE_ID_ADD_COMPLEX_INSTRUMENT:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_ADD_FLEXIBLE_INSTRUMENT:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_ADD_SCALED_SIMPLE_INSTRUMENT:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_AUCTION_BBO:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_AUCTION_CLEARING_PRICE:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_CROSS_REQUEST:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_EXECUTION_SUMMARY:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_FULL_ORDER_EXECUTION:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_HEARTBEAT:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_STATE_CHANGE:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_INSTRUMENT_SUMMARY:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_MASS_INSTRUMENT_STATE_CHANGE:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_ORDER_ADD:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_ORDER_DELETE:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_ORDER_MASS_DELETE:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_ORDER_MODIFY_SAME_PRIO:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_PARTIAL_ORDER_EXECUTION:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_PRODUCT_STATE_CHANGE:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_PRODUCT_SUMMARY:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_QUOTE_REQUEST:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_SNAPSHOT_ORDER:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_TES_TRADE_REPORT:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_TOP_OF_BOOK:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_TRADE_REPORT:
        return t7_eobi_show_application_messages;
    case T7_EOBI_TEMPLATE_ID_TRADE_REVERSAL:
        return t7_eobi_show_application_messages;
    }

    return true;
}

typedef struct t7_eobi_parse t7_eobi_parse;

static unsigned dissect_t7_eobi_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_header_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_t7_eobi_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const t7_eobi_parse *parse);
static unsigned dissect_t7_eobi_message_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const t7_eobi_parse *parse);

struct t7_eobi_parse {
    const value_string *messages;
    unsigned (*dissect)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
    unsigned (*header)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
    unsigned (*message)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const t7_eobi_parse *parse);
};

static const t7_eobi_parse t7_eobi_parse_v150 = { t7_eobi_messages, dissect_t7_eobi_payload, dissect_t7_eobi_header, dissect_t7_eobi_message };
static const t7_eobi_parse t7_eobi_parse_v141 = { t7_eobi_messages, dissect_t7_eobi_payload, dissect_t7_eobi_header, dissect_t7_eobi_message };
static const t7_eobi_parse t7_eobi_parse_v140 = { t7_eobi_messages, dissect_t7_eobi_payload, dissect_t7_eobi_header, dissect_t7_eobi_message };
static const t7_eobi_parse t7_eobi_parse_v131 = { t7_eobi_messages_v131, dissect_t7_eobi_payload_v131, dissect_t7_eobi_header, dissect_t7_eobi_message };
static const t7_eobi_parse t7_eobi_parse_v130 = { t7_eobi_messages_v130, dissect_t7_eobi_payload_v130, dissect_t7_eobi_header, dissect_t7_eobi_message };
static const t7_eobi_parse t7_eobi_parse_v121 = { t7_eobi_messages_v121, dissect_t7_eobi_payload_v121, dissect_t7_eobi_header, dissect_t7_eobi_message };
static const t7_eobi_parse t7_eobi_parse_v120 = { t7_eobi_messages_v120, dissect_t7_eobi_payload_v120, dissect_t7_eobi_header, dissect_t7_eobi_message };
static const t7_eobi_parse t7_eobi_parse_v111 = { t7_eobi_messages_v111, dissect_t7_eobi_payload_v111, dissect_t7_eobi_header, dissect_t7_eobi_message };
static const t7_eobi_parse t7_eobi_parse_v110 = { t7_eobi_messages_v110, dissect_t7_eobi_payload_v110, dissect_t7_eobi_header, dissect_t7_eobi_message };
static const t7_eobi_parse t7_eobi_parse_v101 = { t7_eobi_messages_v101, dissect_t7_eobi_payload_v101, dissect_t7_eobi_header, dissect_t7_eobi_message };
static const t7_eobi_parse t7_eobi_parse_v100 = { t7_eobi_messages_v100, dissect_t7_eobi_payload_v100, dissect_t7_eobi_header, dissect_t7_eobi_message };
static const t7_eobi_parse t7_eobi_parse_v91 = { t7_eobi_messages_v91, dissect_t7_eobi_payload_v91, dissect_t7_eobi_header, dissect_t7_eobi_message };
static const t7_eobi_parse t7_eobi_parse_v90 = { t7_eobi_messages_v90, dissect_t7_eobi_payload_v90, dissect_t7_eobi_header_v90, dissect_t7_eobi_message_v90 };
static const t7_eobi_parse t7_eobi_parse_v81 = { t7_eobi_messages_v81, dissect_t7_eobi_payload_v81, dissect_t7_eobi_header_v90, dissect_t7_eobi_message_v90 };
static const t7_eobi_parse t7_eobi_parse_v80 = { t7_eobi_messages_v80, dissect_t7_eobi_payload_v80, dissect_t7_eobi_header_v90, dissect_t7_eobi_message_v90 };
static const t7_eobi_parse t7_eobi_parse_v71 = { t7_eobi_messages_v71, dissect_t7_eobi_payload_v71, dissect_t7_eobi_header_v90, dissect_t7_eobi_message_v90 };
static const t7_eobi_parse t7_eobi_parse_v70 = { t7_eobi_messages_v70, dissect_t7_eobi_payload_v70, dissect_t7_eobi_header_v90, dissect_t7_eobi_message_v90 };
static const t7_eobi_parse t7_eobi_parse_v61 = { t7_eobi_messages_v61, dissect_t7_eobi_payload_v61, dissect_t7_eobi_header_v90, dissect_t7_eobi_message_v90 };
static const t7_eobi_parse t7_eobi_parse_v60 = { t7_eobi_messages_v60, dissect_t7_eobi_payload_v60, dissect_t7_eobi_header_v90, dissect_t7_eobi_message_v90 };
static const t7_eobi_parse t7_eobi_parse_v50 = { t7_eobi_messages_v50, dissect_t7_eobi_payload_v50, dissect_t7_eobi_header_v90, dissect_t7_eobi_message_v90 };
static const t7_eobi_parse t7_eobi_parse_v40 = { t7_eobi_messages_v40, dissect_t7_eobi_payload_v40, dissect_t7_eobi_header_v90, dissect_t7_eobi_message_v90 };
static const t7_eobi_parse t7_eobi_parse_v30 = { t7_eobi_messages_v30, dissect_t7_eobi_payload_v30, dissect_t7_eobi_header_v90, dissect_t7_eobi_message_v90 };
static const t7_eobi_parse t7_eobi_parse_v25 = { t7_eobi_messages_v25, dissect_t7_eobi_payload_v25, dissect_t7_eobi_header_v90, dissect_t7_eobi_message_v90 };

/* Parse tree of the selected version */
static const t7_eobi_parse *
t7_eobi_parse_for(int version)
{
    switch (version) {
    case T7_EOBI_VERSION_14_1:
        return &t7_eobi_parse_v141;
    case T7_EOBI_VERSION_14_0:
        return &t7_eobi_parse_v140;
    case T7_EOBI_VERSION_13_1:
        return &t7_eobi_parse_v131;
    case T7_EOBI_VERSION_13_0:
        return &t7_eobi_parse_v130;
    case T7_EOBI_VERSION_12_1:
        return &t7_eobi_parse_v121;
    case T7_EOBI_VERSION_12_0:
        return &t7_eobi_parse_v120;
    case T7_EOBI_VERSION_11_1:
        return &t7_eobi_parse_v111;
    case T7_EOBI_VERSION_11_0:
        return &t7_eobi_parse_v110;
    case T7_EOBI_VERSION_10_1:
        return &t7_eobi_parse_v101;
    case T7_EOBI_VERSION_10_0:
        return &t7_eobi_parse_v100;
    case T7_EOBI_VERSION_9_1:
        return &t7_eobi_parse_v91;
    case T7_EOBI_VERSION_9_0:
        return &t7_eobi_parse_v90;
    case T7_EOBI_VERSION_8_1:
        return &t7_eobi_parse_v81;
    case T7_EOBI_VERSION_8_0:
        return &t7_eobi_parse_v80;
    case T7_EOBI_VERSION_7_1:
        return &t7_eobi_parse_v71;
    case T7_EOBI_VERSION_7_0:
        return &t7_eobi_parse_v70;
    case T7_EOBI_VERSION_6_1:
        return &t7_eobi_parse_v61;
    case T7_EOBI_VERSION_6_0:
        return &t7_eobi_parse_v60;
    case T7_EOBI_VERSION_5_0:
        return &t7_eobi_parse_v50;
    case T7_EOBI_VERSION_4_0:
        return &t7_eobi_parse_v40;
    case T7_EOBI_VERSION_3_0:
        return &t7_eobi_parse_v30;
    case T7_EOBI_VERSION_2_5:
        return &t7_eobi_parse_v25;
    default:
        return &t7_eobi_parse_v150;
    }
}

/* Packet Header */
static unsigned
dissect_t7_eobi_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_tree *header = proto_tree_add_subtree(tree, tvb, offset, T7_EOBI_HEADER_SIZE,
        ett_t7_eobi_header, NULL, "Packet Header");

    offset = dissect_t7_eobi_eobi_header(tvb, pinfo, header, offset);
    offset = parse_t7_eobi_appl_seq_num(tvb, pinfo, header, offset);
    offset = parse_t7_eobi_market_segment_id(tvb, pinfo, header, offset);
    offset = parse_t7_eobi_partition_id(tvb, pinfo, header, offset);
    offset = parse_t7_eobi_completion_indicator(tvb, pinfo, header, offset);
    offset = parse_t7_eobi_appl_seq_reset_indicator(tvb, pinfo, header, offset);
    offset = parse_t7_eobi_dscp(tvb, pinfo, header, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(header, hf_t7_eobi_pad4, tvb, offset, T7_EOBI_PAD_4_SIZE, T7_EOBI_PAD_4_ENCODING); } offset += T7_EOBI_PAD_4_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, header, offset);

    return offset;
}

/* Packet Header */
static unsigned
dissect_t7_eobi_header_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_tree *header = proto_tree_add_subtree(tree, tvb, offset, 32,
        ett_t7_eobi_header, NULL, "Packet Header");

    offset = dissect_t7_eobi_eobi_header(tvb, pinfo, header, offset);
    offset = parse_t7_eobi_appl_seq_num(tvb, pinfo, header, offset);
    offset = parse_t7_eobi_market_segment_id(tvb, pinfo, header, offset);
    offset = parse_t7_eobi_partition_id(tvb, pinfo, header, offset);
    offset = parse_t7_eobi_completion_indicator(tvb, pinfo, header, offset);
    offset = parse_t7_eobi_appl_seq_reset_indicator(tvb, pinfo, header, offset);
    if (t7_eobi_show_padding) { proto_tree_add_item(header, hf_t7_eobi_pad5, tvb, offset, T7_EOBI_PAD_5_SIZE, T7_EOBI_PAD_5_ENCODING); } offset += T7_EOBI_PAD_5_SIZE;
    offset = parse_t7_eobi_transact_time(tvb, pinfo, header, offset);

    return offset;
}

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_t7_eobi_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const t7_eobi_parse *parse)
{
    uint32_t body_len = tvb_get_letohs(tvb, offset);
    uint32_t template_id = tvb_get_letohs(tvb, offset + 2);

    const char *name = val_to_str(pinfo->pool, template_id, parse->messages, "Unknown (%u)");

    proto_tree *message = t7_eobi_show(template_id)
        ? proto_tree_add_subtree(tree, tvb, offset, body_len, ett_t7_eobi_message, NULL, name)
        : tree;

    unsigned position = offset;

    position = dissect_t7_eobi_message_header_comp(tvb, pinfo, message, position);

    position = parse->dissect(tvb, pinfo, message, position, template_id);

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + body_len) {
        expert_add_info(pinfo, message, &ei_t7_eobi_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (body_len == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return body_len;
}

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_t7_eobi_message_v90(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const t7_eobi_parse *parse)
{
    uint32_t body_len = tvb_get_letohs(tvb, offset);
    uint32_t template_id = tvb_get_letohs(tvb, offset + 2);

    const char *name = val_to_str(pinfo->pool, template_id, parse->messages, "Unknown (%u)");

    proto_tree *message = t7_eobi_show(template_id)
        ? proto_tree_add_subtree(tree, tvb, offset, body_len, ett_t7_eobi_message, NULL, name)
        : tree;

    unsigned position = offset;

    position = dissect_t7_eobi_message_header_comp(tvb, pinfo, message, position);

    position = parse->dissect(tvb, pinfo, message, position, template_id);

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + body_len) {
        expert_add_info(pinfo, message, &ei_t7_eobi_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (body_len == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return body_len;
}

/* Messages to the end of the payload, returns the position after the last message */
static unsigned
dissect_t7_eobi_messages(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const t7_eobi_parse *parse)
{
    uint32_t messages = 0;

    while (offset < tvb_reported_length(tvb)) {
        offset += parse->message(tvb, pinfo, tree, offset, parse);
        messages++;
    }

    col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u FBE %s", messages, messages == 1 ? "Message" : "Messages");

    return offset;
}

/* Packet: header then counted messages */
static int
dissect_t7_eobi(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    col_set_str(pinfo->cinfo, COL_PROTOCOL, T7_EOBI_PROTOCOL_SHORT);
    col_clear(pinfo->cinfo, COL_INFO);

    proto_item *item = proto_tree_add_item(tree, proto_t7_eobi, tvb, 0, -1, ENC_NA);
    proto_tree *packet = proto_item_add_subtree(item, ett_t7_eobi);

    const t7_eobi_endpoint *endpoint = t7_eobi_endpoint_of(pinfo);

    uint64_t seconds = tvb_get_letoh64(tvb, 24) / UINT64_C(1000000000);
    int version = t7_eobi_version(seconds, t7_eobi_environment(endpoint));

    proto_item_append_text(item, " %s", t7_eobi_version_name(version));

    if (endpoint != NULL) {
        proto_item_append_text(item, ", %s", endpoint->name);
    }

    const t7_eobi_parse *parse = t7_eobi_parse_for(version);
    unsigned position = parse->header(tvb, pinfo, packet, 0);

    position = dissect_t7_eobi_messages(tvb, pinfo, packet, position, parse);

    return (int)position;
}

/* The fewest bytes any frame of the protocol holds, a header without messages */
#define T7_EOBI_MINIMUM_SIZE 32

/* The frame was sent to an endpoint the feed is published on, which
   tells this feed from others sharing the encoding */
static bool
t7_eobi_heur_endpoint(packet_info *pinfo)
{
    return t7_eobi_endpoint_of(pinfo) != NULL;
}

/* Does the frame pass every test of Packet? */
static bool
t7_eobi_heur_accepts(tvbuff_t *tvb _U_, packet_info *pinfo)
{
    if (!t7_eobi_heur_endpoint(pinfo)) {
        return false;
    }

    return true;
}

/* Recognize the protocol by the published endpoint it was sent to */
static bool
dissect_t7_eobi_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    if (tvb_captured_length(tvb) < T7_EOBI_MINIMUM_SIZE) {
        return false;
    }

    if (!t7_eobi_heur_accepts(tvb, pinfo)) {
        return false;
    }

    dissect_t7_eobi(tvb, pinfo, tree, data);

    return true;
}

/*
 * T7 Eobi Registration
 */

void
proto_register_t7_eobi(void)
{
    static hf_register_info hf[] = {

        /* Fields */
        { &hf_t7_eobi_aggressor_side,
            { T7_EOBI_AGGRESSOR_SIDE_NAME,
              T7_EOBI_AGGRESSOR_SIDE_FILTER,
              T7_EOBI_AGGRESSOR_SIDE_TYPE,
              T7_EOBI_AGGRESSOR_SIDE_DISPLAY,
              CF_FUNC(t7_eobi_format_aggressor_side),
              T7_EOBI_AGGRESSOR_SIDE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_aggressor_time,
            { T7_EOBI_AGGRESSOR_TIME_NAME,
              T7_EOBI_AGGRESSOR_TIME_FILTER,
              T7_EOBI_AGGRESSOR_TIME_TYPE,
              T7_EOBI_AGGRESSOR_TIME_DISPLAY,
              NULL,
              T7_EOBI_AGGRESSOR_TIME_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_aggressor_timestamp,
            { T7_EOBI_AGGRESSOR_TIMESTAMP_NAME,
              T7_EOBI_AGGRESSOR_TIMESTAMP_FILTER,
              T7_EOBI_AGGRESSOR_TIMESTAMP_TYPE,
              T7_EOBI_AGGRESSOR_TIMESTAMP_DISPLAY,
              NULL,
              T7_EOBI_AGGRESSOR_TIMESTAMP_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_algorithmic_trade_indicator,
            { T7_EOBI_ALGORITHMIC_TRADE_INDICATOR_NAME,
              T7_EOBI_ALGORITHMIC_TRADE_INDICATOR_FILTER,
              T7_EOBI_ALGORITHMIC_TRADE_INDICATOR_TYPE,
              T7_EOBI_ALGORITHMIC_TRADE_INDICATOR_DISPLAY,
              CF_FUNC(t7_eobi_format_algorithmic_trade_indicator),
              T7_EOBI_ALGORITHMIC_TRADE_INDICATOR_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_appl_seq_num,
            { T7_EOBI_APPL_SEQ_NUM_NAME,
              T7_EOBI_APPL_SEQ_NUM_FILTER,
              T7_EOBI_APPL_SEQ_NUM_TYPE,
              T7_EOBI_APPL_SEQ_NUM_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xffffffff),
              T7_EOBI_APPL_SEQ_NUM_MASK,
              T7_EOBI_APPL_SEQ_NUM_DESCRIPTION,
              HFILL } },
        { &hf_t7_eobi_appl_seq_reset_indicator,
            { T7_EOBI_APPL_SEQ_RESET_INDICATOR_NAME,
              T7_EOBI_APPL_SEQ_RESET_INDICATOR_FILTER,
              T7_EOBI_APPL_SEQ_RESET_INDICATOR_TYPE,
              T7_EOBI_APPL_SEQ_RESET_INDICATOR_DISPLAY,
              CF_FUNC(t7_eobi_format_appl_seq_reset_indicator),
              T7_EOBI_APPL_SEQ_RESET_INDICATOR_MASK,
              T7_EOBI_APPL_SEQ_RESET_INDICATOR_DESCRIPTION,
              HFILL } },
        { &hf_t7_eobi_bid_ord_type,
            { T7_EOBI_BID_ORD_TYPE_NAME,
              T7_EOBI_BID_ORD_TYPE_FILTER,
              T7_EOBI_BID_ORD_TYPE_TYPE,
              T7_EOBI_BID_ORD_TYPE_DISPLAY,
              CF_FUNC(t7_eobi_format_bid_ord_type),
              T7_EOBI_BID_ORD_TYPE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_bid_px,
            { T7_EOBI_BID_PX_NAME,
              T7_EOBI_BID_PX_FILTER,
              T7_EOBI_BID_PX_TYPE,
              T7_EOBI_BID_PX_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_8_64_nullable),
              T7_EOBI_BID_PX_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_bid_size,
            { T7_EOBI_BID_SIZE_NAME,
              T7_EOBI_BID_SIZE_FILTER,
              T7_EOBI_BID_SIZE_TYPE,
              T7_EOBI_BID_SIZE_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_4_64_nullable),
              T7_EOBI_BID_SIZE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_bid_size_v61,
            { T7_EOBI_BID_SIZE_V61_NAME,
              T7_EOBI_BID_SIZE_V61_FILTER,
              T7_EOBI_BID_SIZE_V61_TYPE,
              T7_EOBI_BID_SIZE_V61_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int32_0x80000000),
              T7_EOBI_BID_SIZE_V61_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_body_len,
            { T7_EOBI_BODY_LEN_NAME,
              T7_EOBI_BODY_LEN_FILTER,
              T7_EOBI_BODY_LEN_TYPE,
              T7_EOBI_BODY_LEN_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xffff),
              T7_EOBI_BODY_LEN_MASK,
              T7_EOBI_BODY_LEN_DESCRIPTION,
              HFILL } },
        { &hf_t7_eobi_completion_indicator,
            { T7_EOBI_COMPLETION_INDICATOR_NAME,
              T7_EOBI_COMPLETION_INDICATOR_FILTER,
              T7_EOBI_COMPLETION_INDICATOR_TYPE,
              T7_EOBI_COMPLETION_INDICATOR_DISPLAY,
              CF_FUNC(t7_eobi_format_completion_indicator),
              T7_EOBI_COMPLETION_INDICATOR_MASK,
              T7_EOBI_COMPLETION_INDICATOR_DESCRIPTION,
              HFILL } },
        { &hf_t7_eobi_contract_date,
            { T7_EOBI_CONTRACT_DATE_NAME,
              T7_EOBI_CONTRACT_DATE_FILTER,
              T7_EOBI_CONTRACT_DATE_TYPE,
              T7_EOBI_CONTRACT_DATE_DISPLAY,
              NULL,
              T7_EOBI_CONTRACT_DATE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_cross_request_type,
            { T7_EOBI_CROSS_REQUEST_TYPE_NAME,
              T7_EOBI_CROSS_REQUEST_TYPE_FILTER,
              T7_EOBI_CROSS_REQUEST_TYPE_TYPE,
              T7_EOBI_CROSS_REQUEST_TYPE_DISPLAY,
              CF_FUNC(t7_eobi_format_cross_request_type),
              T7_EOBI_CROSS_REQUEST_TYPE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_dscp,
            { T7_EOBI_DSCP_NAME,
              T7_EOBI_DSCP_FILTER,
              T7_EOBI_DSCP_TYPE,
              T7_EOBI_DSCP_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xff),
              T7_EOBI_DSCP_MASK,
              T7_EOBI_DSCP_DESCRIPTION,
              HFILL } },
        { &hf_t7_eobi_display_qty,
            { T7_EOBI_DISPLAY_QTY_NAME,
              T7_EOBI_DISPLAY_QTY_FILTER,
              T7_EOBI_DISPLAY_QTY_TYPE,
              T7_EOBI_DISPLAY_QTY_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_4_64_nullable),
              T7_EOBI_DISPLAY_QTY_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_display_qty_v61,
            { T7_EOBI_DISPLAY_QTY_V61_NAME,
              T7_EOBI_DISPLAY_QTY_V61_FILTER,
              T7_EOBI_DISPLAY_QTY_V61_TYPE,
              T7_EOBI_DISPLAY_QTY_V61_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int32_0x80000000),
              T7_EOBI_DISPLAY_QTY_V61_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_exec_id,
            { T7_EOBI_EXEC_ID_NAME,
              T7_EOBI_EXEC_ID_FILTER,
              T7_EOBI_EXEC_ID_TYPE,
              T7_EOBI_EXEC_ID_DISPLAY,
              NULL,
              T7_EOBI_EXEC_ID_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_exercise_style,
            { T7_EOBI_EXERCISE_STYLE_NAME,
              T7_EOBI_EXERCISE_STYLE_FILTER,
              T7_EOBI_EXERCISE_STYLE_TYPE,
              T7_EOBI_EXERCISE_STYLE_DISPLAY,
              CF_FUNC(t7_eobi_format_exercise_style),
              T7_EOBI_EXERCISE_STYLE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_fast_market_indicator,
            { T7_EOBI_FAST_MARKET_INDICATOR_NAME,
              T7_EOBI_FAST_MARKET_INDICATOR_FILTER,
              T7_EOBI_FAST_MARKET_INDICATOR_TYPE,
              T7_EOBI_FAST_MARKET_INDICATOR_DISPLAY,
              CF_FUNC(t7_eobi_format_fast_market_indicator),
              T7_EOBI_FAST_MARKET_INDICATOR_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_hhi_indicator,
            { T7_EOBI_HHI_INDICATOR_NAME,
              T7_EOBI_HHI_INDICATOR_FILTER,
              T7_EOBI_HHI_INDICATOR_TYPE,
              T7_EOBI_HHI_INDICATOR_DISPLAY,
              CF_FUNC(t7_eobi_format_hhi_indicator),
              T7_EOBI_HHI_INDICATOR_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_high_px,
            { T7_EOBI_HIGH_PX_NAME,
              T7_EOBI_HIGH_PX_FILTER,
              T7_EOBI_HIGH_PX_TYPE,
              T7_EOBI_HIGH_PX_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_8_64_nullable),
              T7_EOBI_HIGH_PX_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_imbalance_qty,
            { T7_EOBI_IMBALANCE_QTY_NAME,
              T7_EOBI_IMBALANCE_QTY_FILTER,
              T7_EOBI_IMBALANCE_QTY_TYPE,
              T7_EOBI_IMBALANCE_QTY_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_4_64_nullable),
              T7_EOBI_IMBALANCE_QTY_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_imbalance_qty_v61,
            { T7_EOBI_IMBALANCE_QTY_V61_NAME,
              T7_EOBI_IMBALANCE_QTY_V61_FILTER,
              T7_EOBI_IMBALANCE_QTY_V61_TYPE,
              T7_EOBI_IMBALANCE_QTY_V61_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int32_0x80000000),
              T7_EOBI_IMBALANCE_QTY_V61_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_implied_market_indicator,
            { T7_EOBI_IMPLIED_MARKET_INDICATOR_NAME,
              T7_EOBI_IMPLIED_MARKET_INDICATOR_FILTER,
              T7_EOBI_IMPLIED_MARKET_INDICATOR_TYPE,
              T7_EOBI_IMPLIED_MARKET_INDICATOR_DISPLAY,
              CF_FUNC(t7_eobi_format_implied_market_indicator),
              T7_EOBI_IMPLIED_MARKET_INDICATOR_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_input_source,
            { T7_EOBI_INPUT_SOURCE_NAME,
              T7_EOBI_INPUT_SOURCE_FILTER,
              T7_EOBI_INPUT_SOURCE_TYPE,
              T7_EOBI_INPUT_SOURCE_DISPLAY,
              CF_FUNC(t7_eobi_format_input_source),
              T7_EOBI_INPUT_SOURCE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_instrument_scope_product_complex,
            { T7_EOBI_INSTRUMENT_SCOPE_PRODUCT_COMPLEX_NAME,
              T7_EOBI_INSTRUMENT_SCOPE_PRODUCT_COMPLEX_FILTER,
              T7_EOBI_INSTRUMENT_SCOPE_PRODUCT_COMPLEX_TYPE,
              T7_EOBI_INSTRUMENT_SCOPE_PRODUCT_COMPLEX_DISPLAY,
              CF_FUNC(t7_eobi_format_instrument_scope_product_complex),
              T7_EOBI_INSTRUMENT_SCOPE_PRODUCT_COMPLEX_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_last_fragment,
            { T7_EOBI_LAST_FRAGMENT_NAME,
              T7_EOBI_LAST_FRAGMENT_FILTER,
              T7_EOBI_LAST_FRAGMENT_TYPE,
              T7_EOBI_LAST_FRAGMENT_DISPLAY,
              CF_FUNC(t7_eobi_format_last_fragment),
              T7_EOBI_LAST_FRAGMENT_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_last_msg_seq_num_processed,
            { T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_NAME,
              T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_FILTER,
              T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_TYPE,
              T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xffffffff),
              T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_MASK,
              T7_EOBI_LAST_MSG_SEQ_NUM_PROCESSED_DESCRIPTION,
              HFILL } },
        { &hf_t7_eobi_last_px,
            { T7_EOBI_LAST_PX_NAME,
              T7_EOBI_LAST_PX_FILTER,
              T7_EOBI_LAST_PX_TYPE,
              T7_EOBI_LAST_PX_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_8_64_nullable),
              T7_EOBI_LAST_PX_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_last_qty,
            { T7_EOBI_LAST_QTY_NAME,
              T7_EOBI_LAST_QTY_FILTER,
              T7_EOBI_LAST_QTY_TYPE,
              T7_EOBI_LAST_QTY_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_4_64_nullable),
              T7_EOBI_LAST_QTY_MASK,
              T7_EOBI_LAST_QTY_DESCRIPTION,
              HFILL } },
        { &hf_t7_eobi_last_qty_v61,
            { T7_EOBI_LAST_QTY_V61_NAME,
              T7_EOBI_LAST_QTY_V61_FILTER,
              T7_EOBI_LAST_QTY_V61_TYPE,
              T7_EOBI_LAST_QTY_V61_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int32_0x80000000),
              T7_EOBI_LAST_QTY_V61_MASK,
              T7_EOBI_LAST_QTY_V61_DESCRIPTION,
              HFILL } },
        { &hf_t7_eobi_last_update_time,
            { T7_EOBI_LAST_UPDATE_TIME_NAME,
              T7_EOBI_LAST_UPDATE_TIME_FILTER,
              T7_EOBI_LAST_UPDATE_TIME_TYPE,
              T7_EOBI_LAST_UPDATE_TIME_DISPLAY,
              NULL,
              T7_EOBI_LAST_UPDATE_TIME_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_leg_price,
            { T7_EOBI_LEG_PRICE_NAME,
              T7_EOBI_LEG_PRICE_FILTER,
              T7_EOBI_LEG_PRICE_TYPE,
              T7_EOBI_LEG_PRICE_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_8_64_nullable),
              T7_EOBI_LEG_PRICE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_leg_ratio_multiplier,
            { T7_EOBI_LEG_RATIO_MULTIPLIER_NAME,
              T7_EOBI_LEG_RATIO_MULTIPLIER_FILTER,
              T7_EOBI_LEG_RATIO_MULTIPLIER_TYPE,
              T7_EOBI_LEG_RATIO_MULTIPLIER_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xffffffff),
              T7_EOBI_LEG_RATIO_MULTIPLIER_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_leg_ratio_qty,
            { T7_EOBI_LEG_RATIO_QTY_NAME,
              T7_EOBI_LEG_RATIO_QTY_FILTER,
              T7_EOBI_LEG_RATIO_QTY_TYPE,
              T7_EOBI_LEG_RATIO_QTY_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int32_0x80000000),
              T7_EOBI_LEG_RATIO_QTY_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_leg_security_id,
            { T7_EOBI_LEG_SECURITY_ID_NAME,
              T7_EOBI_LEG_SECURITY_ID_FILTER,
              T7_EOBI_LEG_SECURITY_ID_TYPE,
              T7_EOBI_LEG_SECURITY_ID_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int64_0x8000000000000000),
              T7_EOBI_LEG_SECURITY_ID_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_leg_security_type,
            { T7_EOBI_LEG_SECURITY_TYPE_NAME,
              T7_EOBI_LEG_SECURITY_TYPE_FILTER,
              T7_EOBI_LEG_SECURITY_TYPE_TYPE,
              T7_EOBI_LEG_SECURITY_TYPE_DISPLAY,
              CF_FUNC(t7_eobi_format_leg_security_type),
              T7_EOBI_LEG_SECURITY_TYPE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_leg_side,
            { T7_EOBI_LEG_SIDE_NAME,
              T7_EOBI_LEG_SIDE_FILTER,
              T7_EOBI_LEG_SIDE_TYPE,
              T7_EOBI_LEG_SIDE_DISPLAY,
              CF_FUNC(t7_eobi_format_leg_side),
              T7_EOBI_LEG_SIDE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_leg_symbol,
            { T7_EOBI_LEG_SYMBOL_NAME,
              T7_EOBI_LEG_SYMBOL_FILTER,
              T7_EOBI_LEG_SYMBOL_TYPE,
              T7_EOBI_LEG_SYMBOL_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int32_0x80000000),
              T7_EOBI_LEG_SYMBOL_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_low_px,
            { T7_EOBI_LOW_PX_NAME,
              T7_EOBI_LOW_PX_FILTER,
              T7_EOBI_LOW_PX_TYPE,
              T7_EOBI_LOW_PX_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_8_64_nullable),
              T7_EOBI_LOW_PX_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_market_condition,
            { T7_EOBI_MARKET_CONDITION_NAME,
              T7_EOBI_MARKET_CONDITION_FILTER,
              T7_EOBI_MARKET_CONDITION_TYPE,
              T7_EOBI_MARKET_CONDITION_DISPLAY,
              CF_FUNC(t7_eobi_format_market_condition),
              T7_EOBI_MARKET_CONDITION_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_market_segment_id,
            { T7_EOBI_MARKET_SEGMENT_ID_NAME,
              T7_EOBI_MARKET_SEGMENT_ID_FILTER,
              T7_EOBI_MARKET_SEGMENT_ID_TYPE,
              T7_EOBI_MARKET_SEGMENT_ID_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int32_0x80000000),
              T7_EOBI_MARKET_SEGMENT_ID_MASK,
              T7_EOBI_MARKET_SEGMENT_ID_DESCRIPTION,
              HFILL } },
        { &hf_t7_eobi_mass_market_condition,
            { T7_EOBI_MASS_MARKET_CONDITION_NAME,
              T7_EOBI_MASS_MARKET_CONDITION_FILTER,
              T7_EOBI_MASS_MARKET_CONDITION_TYPE,
              T7_EOBI_MASS_MARKET_CONDITION_DISPLAY,
              CF_FUNC(t7_eobi_format_mass_market_condition),
              T7_EOBI_MASS_MARKET_CONDITION_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_mass_sold_out_indicator,
            { T7_EOBI_MASS_SOLD_OUT_INDICATOR_NAME,
              T7_EOBI_MASS_SOLD_OUT_INDICATOR_FILTER,
              T7_EOBI_MASS_SOLD_OUT_INDICATOR_TYPE,
              T7_EOBI_MASS_SOLD_OUT_INDICATOR_DISPLAY,
              CF_FUNC(t7_eobi_format_mass_sold_out_indicator),
              T7_EOBI_MASS_SOLD_OUT_INDICATOR_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_match_sub_type,
            { T7_EOBI_MATCH_SUB_TYPE_NAME,
              T7_EOBI_MATCH_SUB_TYPE_FILTER,
              T7_EOBI_MATCH_SUB_TYPE_TYPE,
              T7_EOBI_MATCH_SUB_TYPE_DISPLAY,
              CF_FUNC(t7_eobi_format_match_sub_type),
              T7_EOBI_MATCH_SUB_TYPE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_match_type,
            { T7_EOBI_MATCH_TYPE_NAME,
              T7_EOBI_MATCH_TYPE_FILTER,
              T7_EOBI_MATCH_TYPE_TYPE,
              T7_EOBI_MATCH_TYPE_DISPLAY,
              CF_FUNC(t7_eobi_format_match_type),
              T7_EOBI_MATCH_TYPE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_maturity_date,
            { T7_EOBI_MATURITY_DATE_NAME,
              T7_EOBI_MATURITY_DATE_FILTER,
              T7_EOBI_MATURITY_DATE_TYPE,
              T7_EOBI_MATURITY_DATE_DISPLAY,
              NULL,
              T7_EOBI_MATURITY_DATE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_md_entry_px,
            { T7_EOBI_MD_ENTRY_PX_NAME,
              T7_EOBI_MD_ENTRY_PX_FILTER,
              T7_EOBI_MD_ENTRY_PX_TYPE,
              T7_EOBI_MD_ENTRY_PX_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_8_64_nullable),
              T7_EOBI_MD_ENTRY_PX_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_md_entry_size,
            { T7_EOBI_MD_ENTRY_SIZE_NAME,
              T7_EOBI_MD_ENTRY_SIZE_FILTER,
              T7_EOBI_MD_ENTRY_SIZE_TYPE,
              T7_EOBI_MD_ENTRY_SIZE_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_4_64_nullable),
              T7_EOBI_MD_ENTRY_SIZE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_md_entry_size_v61,
            { T7_EOBI_MD_ENTRY_SIZE_V61_NAME,
              T7_EOBI_MD_ENTRY_SIZE_V61_FILTER,
              T7_EOBI_MD_ENTRY_SIZE_V61_TYPE,
              T7_EOBI_MD_ENTRY_SIZE_V61_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int32_0x80000000),
              T7_EOBI_MD_ENTRY_SIZE_V61_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_md_entry_type,
            { T7_EOBI_MD_ENTRY_TYPE_NAME,
              T7_EOBI_MD_ENTRY_TYPE_FILTER,
              T7_EOBI_MD_ENTRY_TYPE_TYPE,
              T7_EOBI_MD_ENTRY_TYPE_DISPLAY,
              CF_FUNC(t7_eobi_format_md_entry_type),
              T7_EOBI_MD_ENTRY_TYPE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_md_origin_type,
            { T7_EOBI_MD_ORIGIN_TYPE_NAME,
              T7_EOBI_MD_ORIGIN_TYPE_FILTER,
              T7_EOBI_MD_ORIGIN_TYPE_TYPE,
              T7_EOBI_MD_ORIGIN_TYPE_DISPLAY,
              CF_FUNC(t7_eobi_format_md_origin_type),
              T7_EOBI_MD_ORIGIN_TYPE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_msg_seq_num,
            { T7_EOBI_MSG_SEQ_NUM_NAME,
              T7_EOBI_MSG_SEQ_NUM_FILTER,
              T7_EOBI_MSG_SEQ_NUM_TYPE,
              T7_EOBI_MSG_SEQ_NUM_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xffffffff),
              T7_EOBI_MSG_SEQ_NUM_MASK,
              T7_EOBI_MSG_SEQ_NUM_DESCRIPTION,
              HFILL } },
        { &hf_t7_eobi_multi_leg_price_model,
            { T7_EOBI_MULTI_LEG_PRICE_MODEL_NAME,
              T7_EOBI_MULTI_LEG_PRICE_MODEL_FILTER,
              T7_EOBI_MULTI_LEG_PRICE_MODEL_TYPE,
              T7_EOBI_MULTI_LEG_PRICE_MODEL_DISPLAY,
              CF_FUNC(t7_eobi_format_multi_leg_price_model),
              T7_EOBI_MULTI_LEG_PRICE_MODEL_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_multi_leg_reporting_type,
            { T7_EOBI_MULTI_LEG_REPORTING_TYPE_NAME,
              T7_EOBI_MULTI_LEG_REPORTING_TYPE_FILTER,
              T7_EOBI_MULTI_LEG_REPORTING_TYPE_TYPE,
              T7_EOBI_MULTI_LEG_REPORTING_TYPE_DISPLAY,
              CF_FUNC(t7_eobi_format_multi_leg_reporting_type),
              T7_EOBI_MULTI_LEG_REPORTING_TYPE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_no_legs,
            { T7_EOBI_NO_LEGS_NAME,
              T7_EOBI_NO_LEGS_FILTER,
              T7_EOBI_NO_LEGS_TYPE,
              T7_EOBI_NO_LEGS_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xff),
              T7_EOBI_NO_LEGS_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_no_md_entries,
            { T7_EOBI_NO_MD_ENTRIES_NAME,
              T7_EOBI_NO_MD_ENTRIES_FILTER,
              T7_EOBI_NO_MD_ENTRIES_TYPE,
              T7_EOBI_NO_MD_ENTRIES_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xff),
              T7_EOBI_NO_MD_ENTRIES_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_no_related_sym,
            { T7_EOBI_NO_RELATED_SYM_NAME,
              T7_EOBI_NO_RELATED_SYM_FILTER,
              T7_EOBI_NO_RELATED_SYM_TYPE,
              T7_EOBI_NO_RELATED_SYM_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xff),
              T7_EOBI_NO_RELATED_SYM_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_non_disclosed_trade_volume,
            { T7_EOBI_NON_DISCLOSED_TRADE_VOLUME_NAME,
              T7_EOBI_NON_DISCLOSED_TRADE_VOLUME_FILTER,
              T7_EOBI_NON_DISCLOSED_TRADE_VOLUME_TYPE,
              T7_EOBI_NON_DISCLOSED_TRADE_VOLUME_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_4_64_nullable),
              T7_EOBI_NON_DISCLOSED_TRADE_VOLUME_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_number_of_buy_orders,
            { T7_EOBI_NUMBER_OF_BUY_ORDERS_NAME,
              T7_EOBI_NUMBER_OF_BUY_ORDERS_FILTER,
              T7_EOBI_NUMBER_OF_BUY_ORDERS_TYPE,
              T7_EOBI_NUMBER_OF_BUY_ORDERS_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xffff),
              T7_EOBI_NUMBER_OF_BUY_ORDERS_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_number_of_buy_sides,
            { T7_EOBI_NUMBER_OF_BUY_SIDES_NAME,
              T7_EOBI_NUMBER_OF_BUY_SIDES_FILTER,
              T7_EOBI_NUMBER_OF_BUY_SIDES_TYPE,
              T7_EOBI_NUMBER_OF_BUY_SIDES_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xffff),
              T7_EOBI_NUMBER_OF_BUY_SIDES_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_number_of_sell_orders,
            { T7_EOBI_NUMBER_OF_SELL_ORDERS_NAME,
              T7_EOBI_NUMBER_OF_SELL_ORDERS_FILTER,
              T7_EOBI_NUMBER_OF_SELL_ORDERS_TYPE,
              T7_EOBI_NUMBER_OF_SELL_ORDERS_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xffff),
              T7_EOBI_NUMBER_OF_SELL_ORDERS_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_number_of_sell_sides,
            { T7_EOBI_NUMBER_OF_SELL_SIDES_NAME,
              T7_EOBI_NUMBER_OF_SELL_SIDES_FILTER,
              T7_EOBI_NUMBER_OF_SELL_SIDES_TYPE,
              T7_EOBI_NUMBER_OF_SELL_SIDES_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xffff),
              T7_EOBI_NUMBER_OF_SELL_SIDES_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_offer_ord_type,
            { T7_EOBI_OFFER_ORD_TYPE_NAME,
              T7_EOBI_OFFER_ORD_TYPE_FILTER,
              T7_EOBI_OFFER_ORD_TYPE_TYPE,
              T7_EOBI_OFFER_ORD_TYPE_DISPLAY,
              CF_FUNC(t7_eobi_format_offer_ord_type),
              T7_EOBI_OFFER_ORD_TYPE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_offer_px,
            { T7_EOBI_OFFER_PX_NAME,
              T7_EOBI_OFFER_PX_FILTER,
              T7_EOBI_OFFER_PX_TYPE,
              T7_EOBI_OFFER_PX_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_8_64_nullable),
              T7_EOBI_OFFER_PX_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_offer_size,
            { T7_EOBI_OFFER_SIZE_NAME,
              T7_EOBI_OFFER_SIZE_FILTER,
              T7_EOBI_OFFER_SIZE_TYPE,
              T7_EOBI_OFFER_SIZE_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_4_64_nullable),
              T7_EOBI_OFFER_SIZE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_offer_size_v61,
            { T7_EOBI_OFFER_SIZE_V61_NAME,
              T7_EOBI_OFFER_SIZE_V61_FILTER,
              T7_EOBI_OFFER_SIZE_V61_TYPE,
              T7_EOBI_OFFER_SIZE_V61_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int32_0x80000000),
              T7_EOBI_OFFER_SIZE_V61_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_opt_attribute,
            { T7_EOBI_OPT_ATTRIBUTE_NAME,
              T7_EOBI_OPT_ATTRIBUTE_FILTER,
              T7_EOBI_OPT_ATTRIBUTE_TYPE,
              T7_EOBI_OPT_ATTRIBUTE_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xffffffff),
              T7_EOBI_OPT_ATTRIBUTE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_ord_type,
            { T7_EOBI_ORD_TYPE_NAME,
              T7_EOBI_ORD_TYPE_FILTER,
              T7_EOBI_ORD_TYPE_TYPE,
              T7_EOBI_ORD_TYPE_DISPLAY,
              CF_FUNC(t7_eobi_format_ord_type),
              T7_EOBI_ORD_TYPE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_pad1,
            { T7_EOBI_PAD_1_NAME,
              T7_EOBI_PAD_1_FILTER,
              T7_EOBI_PAD_1_TYPE,
              T7_EOBI_PAD_1_DISPLAY,
              NULL,
              T7_EOBI_PAD_1_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_pad2,
            { T7_EOBI_PAD_2_NAME,
              T7_EOBI_PAD_2_FILTER,
              T7_EOBI_PAD_2_TYPE,
              T7_EOBI_PAD_2_DISPLAY,
              NULL,
              T7_EOBI_PAD_2_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_pad3,
            { T7_EOBI_PAD_3_NAME,
              T7_EOBI_PAD_3_FILTER,
              T7_EOBI_PAD_3_TYPE,
              T7_EOBI_PAD_3_DISPLAY,
              NULL,
              T7_EOBI_PAD_3_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_pad4,
            { T7_EOBI_PAD_4_NAME,
              T7_EOBI_PAD_4_FILTER,
              T7_EOBI_PAD_4_TYPE,
              T7_EOBI_PAD_4_DISPLAY,
              NULL,
              T7_EOBI_PAD_4_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_pad5,
            { T7_EOBI_PAD_5_NAME,
              T7_EOBI_PAD_5_FILTER,
              T7_EOBI_PAD_5_TYPE,
              T7_EOBI_PAD_5_DISPLAY,
              NULL,
              T7_EOBI_PAD_5_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_pad6,
            { T7_EOBI_PAD_6_NAME,
              T7_EOBI_PAD_6_FILTER,
              T7_EOBI_PAD_6_TYPE,
              T7_EOBI_PAD_6_DISPLAY,
              NULL,
              T7_EOBI_PAD_6_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_pad7,
            { T7_EOBI_PAD_7_NAME,
              T7_EOBI_PAD_7_FILTER,
              T7_EOBI_PAD_7_TYPE,
              T7_EOBI_PAD_7_DISPLAY,
              NULL,
              T7_EOBI_PAD_7_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_partition_id,
            { T7_EOBI_PARTITION_ID_NAME,
              T7_EOBI_PARTITION_ID_FILTER,
              T7_EOBI_PARTITION_ID_TYPE,
              T7_EOBI_PARTITION_ID_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xff),
              T7_EOBI_PARTITION_ID_MASK,
              T7_EOBI_PARTITION_ID_DESCRIPTION,
              HFILL } },
        { &hf_t7_eobi_potential_security_trading_event,
            { T7_EOBI_POTENTIAL_SECURITY_TRADING_EVENT_NAME,
              T7_EOBI_POTENTIAL_SECURITY_TRADING_EVENT_FILTER,
              T7_EOBI_POTENTIAL_SECURITY_TRADING_EVENT_TYPE,
              T7_EOBI_POTENTIAL_SECURITY_TRADING_EVENT_DISPLAY,
              CF_FUNC(t7_eobi_format_potential_security_trading_event),
              T7_EOBI_POTENTIAL_SECURITY_TRADING_EVENT_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_prev_display_qty,
            { T7_EOBI_PREV_DISPLAY_QTY_NAME,
              T7_EOBI_PREV_DISPLAY_QTY_FILTER,
              T7_EOBI_PREV_DISPLAY_QTY_TYPE,
              T7_EOBI_PREV_DISPLAY_QTY_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_4_64_nullable),
              T7_EOBI_PREV_DISPLAY_QTY_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_prev_display_qty_v61,
            { T7_EOBI_PREV_DISPLAY_QTY_V61_NAME,
              T7_EOBI_PREV_DISPLAY_QTY_V61_FILTER,
              T7_EOBI_PREV_DISPLAY_QTY_V61_TYPE,
              T7_EOBI_PREV_DISPLAY_QTY_V61_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int32_0x80000000),
              T7_EOBI_PREV_DISPLAY_QTY_V61_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_prev_price,
            { T7_EOBI_PREV_PRICE_NAME,
              T7_EOBI_PREV_PRICE_FILTER,
              T7_EOBI_PREV_PRICE_TYPE,
              T7_EOBI_PREV_PRICE_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_8_64_nullable),
              T7_EOBI_PREV_PRICE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_prev_price_hhi_indicator,
            { T7_EOBI_PREV_PRICE_HHI_INDICATOR_NAME,
              T7_EOBI_PREV_PRICE_HHI_INDICATOR_FILTER,
              T7_EOBI_PREV_PRICE_HHI_INDICATOR_TYPE,
              T7_EOBI_PREV_PRICE_HHI_INDICATOR_DISPLAY,
              CF_FUNC(t7_eobi_format_prev_price_hhi_indicator),
              T7_EOBI_PREV_PRICE_HHI_INDICATOR_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_price,
            { T7_EOBI_PRICE_NAME,
              T7_EOBI_PRICE_FILTER,
              T7_EOBI_PRICE_TYPE,
              T7_EOBI_PRICE_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_8_64_nullable),
              T7_EOBI_PRICE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_product_complex,
            { T7_EOBI_PRODUCT_COMPLEX_NAME,
              T7_EOBI_PRODUCT_COMPLEX_FILTER,
              T7_EOBI_PRODUCT_COMPLEX_TYPE,
              T7_EOBI_PRODUCT_COMPLEX_DISPLAY,
              CF_FUNC(t7_eobi_format_product_complex),
              T7_EOBI_PRODUCT_COMPLEX_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_put_or_call,
            { T7_EOBI_PUT_OR_CALL_NAME,
              T7_EOBI_PUT_OR_CALL_FILTER,
              T7_EOBI_PUT_OR_CALL_TYPE,
              T7_EOBI_PUT_OR_CALL_DISPLAY,
              CF_FUNC(t7_eobi_format_put_or_call),
              T7_EOBI_PUT_OR_CALL_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_quantity_scaling_factor,
            { T7_EOBI_QUANTITY_SCALING_FACTOR_NAME,
              T7_EOBI_QUANTITY_SCALING_FACTOR_FILTER,
              T7_EOBI_QUANTITY_SCALING_FACTOR_TYPE,
              T7_EOBI_QUANTITY_SCALING_FACTOR_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xffff),
              T7_EOBI_QUANTITY_SCALING_FACTOR_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_related_price,
            { T7_EOBI_RELATED_PRICE_NAME,
              T7_EOBI_RELATED_PRICE_FILTER,
              T7_EOBI_RELATED_PRICE_TYPE,
              T7_EOBI_RELATED_PRICE_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_8_64_nullable),
              T7_EOBI_RELATED_PRICE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_related_price_type,
            { T7_EOBI_RELATED_PRICE_TYPE_NAME,
              T7_EOBI_RELATED_PRICE_TYPE_FILTER,
              T7_EOBI_RELATED_PRICE_TYPE_TYPE,
              T7_EOBI_RELATED_PRICE_TYPE_DISPLAY,
              CF_FUNC(t7_eobi_format_related_price_type),
              T7_EOBI_RELATED_PRICE_TYPE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_related_security_id,
            { T7_EOBI_RELATED_SECURITY_ID_NAME,
              T7_EOBI_RELATED_SECURITY_ID_FILTER,
              T7_EOBI_RELATED_SECURITY_ID_TYPE,
              T7_EOBI_RELATED_SECURITY_ID_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int64_0x8000000000000000),
              T7_EOBI_RELATED_SECURITY_ID_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_request_time,
            { T7_EOBI_REQUEST_TIME_NAME,
              T7_EOBI_REQUEST_TIME_FILTER,
              T7_EOBI_REQUEST_TIME_TYPE,
              T7_EOBI_REQUEST_TIME_DISPLAY,
              NULL,
              T7_EOBI_REQUEST_TIME_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_resting_cxl_qty,
            { T7_EOBI_RESTING_CXL_QTY_NAME,
              T7_EOBI_RESTING_CXL_QTY_FILTER,
              T7_EOBI_RESTING_CXL_QTY_TYPE,
              T7_EOBI_RESTING_CXL_QTY_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_4_64_nullable),
              T7_EOBI_RESTING_CXL_QTY_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_resting_cxl_qty_v61,
            { T7_EOBI_RESTING_CXL_QTY_V61_NAME,
              T7_EOBI_RESTING_CXL_QTY_V61_FILTER,
              T7_EOBI_RESTING_CXL_QTY_V61_TYPE,
              T7_EOBI_RESTING_CXL_QTY_V61_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int32_0x80000000),
              T7_EOBI_RESTING_CXL_QTY_V61_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_resting_hidden_qty,
            { T7_EOBI_RESTING_HIDDEN_QTY_NAME,
              T7_EOBI_RESTING_HIDDEN_QTY_FILTER,
              T7_EOBI_RESTING_HIDDEN_QTY_TYPE,
              T7_EOBI_RESTING_HIDDEN_QTY_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_4_64_nullable),
              T7_EOBI_RESTING_HIDDEN_QTY_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_resting_hidden_qty_v70,
            { T7_EOBI_RESTING_HIDDEN_QTY_V70_NAME,
              T7_EOBI_RESTING_HIDDEN_QTY_V70_FILTER,
              T7_EOBI_RESTING_HIDDEN_QTY_V70_TYPE,
              T7_EOBI_RESTING_HIDDEN_QTY_V70_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int64_0x8000000000000000),
              T7_EOBI_RESTING_HIDDEN_QTY_V70_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_resting_hidden_qty_v61,
            { T7_EOBI_RESTING_HIDDEN_QTY_V61_NAME,
              T7_EOBI_RESTING_HIDDEN_QTY_V61_FILTER,
              T7_EOBI_RESTING_HIDDEN_QTY_V61_TYPE,
              T7_EOBI_RESTING_HIDDEN_QTY_V61_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int32_0x80000000),
              T7_EOBI_RESTING_HIDDEN_QTY_V61_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_security_desc,
            { T7_EOBI_SECURITY_DESC_NAME,
              T7_EOBI_SECURITY_DESC_FILTER,
              T7_EOBI_SECURITY_DESC_TYPE,
              T7_EOBI_SECURITY_DESC_DISPLAY,
              NULL,
              T7_EOBI_SECURITY_DESC_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_security_id,
            { T7_EOBI_SECURITY_ID_NAME,
              T7_EOBI_SECURITY_ID_FILTER,
              T7_EOBI_SECURITY_ID_TYPE,
              T7_EOBI_SECURITY_ID_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int64_0x8000000000000000),
              T7_EOBI_SECURITY_ID_MASK,
              T7_EOBI_SECURITY_ID_DESCRIPTION,
              HFILL } },
        { &hf_t7_eobi_security_mass_status,
            { T7_EOBI_SECURITY_MASS_STATUS_NAME,
              T7_EOBI_SECURITY_MASS_STATUS_FILTER,
              T7_EOBI_SECURITY_MASS_STATUS_TYPE,
              T7_EOBI_SECURITY_MASS_STATUS_DISPLAY,
              CF_FUNC(t7_eobi_format_security_mass_status),
              T7_EOBI_SECURITY_MASS_STATUS_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_security_mass_trading_event,
            { T7_EOBI_SECURITY_MASS_TRADING_EVENT_NAME,
              T7_EOBI_SECURITY_MASS_TRADING_EVENT_FILTER,
              T7_EOBI_SECURITY_MASS_TRADING_EVENT_TYPE,
              T7_EOBI_SECURITY_MASS_TRADING_EVENT_DISPLAY,
              CF_FUNC(t7_eobi_format_security_mass_trading_event),
              T7_EOBI_SECURITY_MASS_TRADING_EVENT_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_security_mass_trading_status,
            { T7_EOBI_SECURITY_MASS_TRADING_STATUS_NAME,
              T7_EOBI_SECURITY_MASS_TRADING_STATUS_FILTER,
              T7_EOBI_SECURITY_MASS_TRADING_STATUS_TYPE,
              T7_EOBI_SECURITY_MASS_TRADING_STATUS_DISPLAY,
              CF_FUNC(t7_eobi_format_security_mass_trading_status),
              T7_EOBI_SECURITY_MASS_TRADING_STATUS_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_security_reference_data_supplement,
            { T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_NAME,
              T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_FILTER,
              T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_TYPE,
              T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_DISPLAY,
              NULL,
              T7_EOBI_SECURITY_REFERENCE_DATA_SUPPLEMENT_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_security_status,
            { T7_EOBI_SECURITY_STATUS_NAME,
              T7_EOBI_SECURITY_STATUS_FILTER,
              T7_EOBI_SECURITY_STATUS_TYPE,
              T7_EOBI_SECURITY_STATUS_DISPLAY,
              CF_FUNC(t7_eobi_format_security_status),
              T7_EOBI_SECURITY_STATUS_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_security_sub_type,
            { T7_EOBI_SECURITY_SUB_TYPE_NAME,
              T7_EOBI_SECURITY_SUB_TYPE_FILTER,
              T7_EOBI_SECURITY_SUB_TYPE_TYPE,
              T7_EOBI_SECURITY_SUB_TYPE_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_int32_0x80000000),
              T7_EOBI_SECURITY_SUB_TYPE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_security_trading_event,
            { T7_EOBI_SECURITY_TRADING_EVENT_NAME,
              T7_EOBI_SECURITY_TRADING_EVENT_FILTER,
              T7_EOBI_SECURITY_TRADING_EVENT_TYPE,
              T7_EOBI_SECURITY_TRADING_EVENT_DISPLAY,
              CF_FUNC(t7_eobi_format_security_trading_event),
              T7_EOBI_SECURITY_TRADING_EVENT_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_security_trading_status,
            { T7_EOBI_SECURITY_TRADING_STATUS_NAME,
              T7_EOBI_SECURITY_TRADING_STATUS_FILTER,
              T7_EOBI_SECURITY_TRADING_STATUS_TYPE,
              T7_EOBI_SECURITY_TRADING_STATUS_DISPLAY,
              CF_FUNC(t7_eobi_format_security_trading_status),
              T7_EOBI_SECURITY_TRADING_STATUS_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_security_type,
            { T7_EOBI_SECURITY_TYPE_NAME,
              T7_EOBI_SECURITY_TYPE_FILTER,
              T7_EOBI_SECURITY_TYPE_TYPE,
              T7_EOBI_SECURITY_TYPE_DISPLAY,
              CF_FUNC(t7_eobi_format_security_type),
              T7_EOBI_SECURITY_TYPE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_settl_method,
            { T7_EOBI_SETTL_METHOD_NAME,
              T7_EOBI_SETTL_METHOD_FILTER,
              T7_EOBI_SETTL_METHOD_TYPE,
              T7_EOBI_SETTL_METHOD_DISPLAY,
              CF_FUNC(t7_eobi_format_settl_method),
              T7_EOBI_SETTL_METHOD_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_side,
            { T7_EOBI_SIDE_NAME,
              T7_EOBI_SIDE_FILTER,
              T7_EOBI_SIDE_TYPE,
              T7_EOBI_SIDE_DISPLAY,
              CF_FUNC(t7_eobi_format_side),
              T7_EOBI_SIDE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_sold_out_indicator,
            { T7_EOBI_SOLD_OUT_INDICATOR_NAME,
              T7_EOBI_SOLD_OUT_INDICATOR_FILTER,
              T7_EOBI_SOLD_OUT_INDICATOR_TYPE,
              T7_EOBI_SOLD_OUT_INDICATOR_DISPLAY,
              CF_FUNC(t7_eobi_format_sold_out_indicator),
              T7_EOBI_SOLD_OUT_INDICATOR_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_strike_price,
            { T7_EOBI_STRIKE_PRICE_NAME,
              T7_EOBI_STRIKE_PRICE_FILTER,
              T7_EOBI_STRIKE_PRICE_TYPE,
              T7_EOBI_STRIKE_PRICE_DISPLAY,
              CF_FUNC(t7_eobi_format_decimal_8_64_nullable),
              T7_EOBI_STRIKE_PRICE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_template_id,
            { T7_EOBI_TEMPLATE_ID_NAME,
              T7_EOBI_TEMPLATE_ID_FILTER,
              T7_EOBI_TEMPLATE_ID_TYPE,
              T7_EOBI_TEMPLATE_ID_DISPLAY,
              CF_FUNC(t7_eobi_format_template_id),
              T7_EOBI_TEMPLATE_ID_MASK,
              T7_EOBI_TEMPLATE_ID_DESCRIPTION,
              HFILL } },
        { &hf_t7_eobi_tes_security_mass_status,
            { T7_EOBI_TES_SECURITY_MASS_STATUS_NAME,
              T7_EOBI_TES_SECURITY_MASS_STATUS_FILTER,
              T7_EOBI_TES_SECURITY_MASS_STATUS_TYPE,
              T7_EOBI_TES_SECURITY_MASS_STATUS_DISPLAY,
              CF_FUNC(t7_eobi_format_tes_security_mass_status),
              T7_EOBI_TES_SECURITY_MASS_STATUS_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_tes_security_status,
            { T7_EOBI_TES_SECURITY_STATUS_NAME,
              T7_EOBI_TES_SECURITY_STATUS_FILTER,
              T7_EOBI_TES_SECURITY_STATUS_TYPE,
              T7_EOBI_TES_SECURITY_STATUS_DISPLAY,
              CF_FUNC(t7_eobi_format_tes_security_status),
              T7_EOBI_TES_SECURITY_STATUS_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_tes_trad_ses_status,
            { T7_EOBI_TES_TRAD_SES_STATUS_NAME,
              T7_EOBI_TES_TRAD_SES_STATUS_FILTER,
              T7_EOBI_TES_TRAD_SES_STATUS_TYPE,
              T7_EOBI_TES_TRAD_SES_STATUS_DISPLAY,
              CF_FUNC(t7_eobi_format_tes_trad_ses_status),
              T7_EOBI_TES_TRAD_SES_STATUS_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_tot_no_orders,
            { T7_EOBI_TOT_NO_ORDERS_NAME,
              T7_EOBI_TOT_NO_ORDERS_FILTER,
              T7_EOBI_TOT_NO_ORDERS_TYPE,
              T7_EOBI_TOT_NO_ORDERS_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xffff),
              T7_EOBI_TOT_NO_ORDERS_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_trad_ses_status,
            { T7_EOBI_TRAD_SES_STATUS_NAME,
              T7_EOBI_TRAD_SES_STATUS_FILTER,
              T7_EOBI_TRAD_SES_STATUS_TYPE,
              T7_EOBI_TRAD_SES_STATUS_DISPLAY,
              CF_FUNC(t7_eobi_format_trad_ses_status),
              T7_EOBI_TRAD_SES_STATUS_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_trade_condition,
            { T7_EOBI_TRADE_CONDITION_NAME,
              T7_EOBI_TRADE_CONDITION_FILTER,
              T7_EOBI_TRADE_CONDITION_TYPE,
              T7_EOBI_TRADE_CONDITION_DISPLAY,
              CF_FUNC(t7_eobi_format_trade_condition),
              T7_EOBI_TRADE_CONDITION_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_trade_condition_v80,
            { T7_EOBI_TRADE_CONDITION_V80_NAME,
              T7_EOBI_TRADE_CONDITION_V80_FILTER,
              T7_EOBI_TRADE_CONDITION_V80_TYPE,
              T7_EOBI_TRADE_CONDITION_V80_DISPLAY,
              CF_FUNC(t7_eobi_format_trade_condition_v80),
              T7_EOBI_TRADE_CONDITION_V80_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_trading_hhi_indicator,
            { T7_EOBI_TRADING_HHI_INDICATOR_NAME,
              T7_EOBI_TRADING_HHI_INDICATOR_FILTER,
              T7_EOBI_TRADING_HHI_INDICATOR_TYPE,
              T7_EOBI_TRADING_HHI_INDICATOR_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xff),
              T7_EOBI_TRADING_HHI_INDICATOR_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_trading_session_id,
            { T7_EOBI_TRADING_SESSION_ID_NAME,
              T7_EOBI_TRADING_SESSION_ID_FILTER,
              T7_EOBI_TRADING_SESSION_ID_TYPE,
              T7_EOBI_TRADING_SESSION_ID_DISPLAY,
              CF_FUNC(t7_eobi_format_trading_session_id),
              T7_EOBI_TRADING_SESSION_ID_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_trading_session_sub_id,
            { T7_EOBI_TRADING_SESSION_SUB_ID_NAME,
              T7_EOBI_TRADING_SESSION_SUB_ID_FILTER,
              T7_EOBI_TRADING_SESSION_SUB_ID_TYPE,
              T7_EOBI_TRADING_SESSION_SUB_ID_DISPLAY,
              CF_FUNC(t7_eobi_format_trading_session_sub_id),
              T7_EOBI_TRADING_SESSION_SUB_ID_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_trading_style,
            { T7_EOBI_TRADING_STYLE_NAME,
              T7_EOBI_TRADING_STYLE_FILTER,
              T7_EOBI_TRADING_STYLE_TYPE,
              T7_EOBI_TRADING_STYLE_DISPLAY,
              CF_FUNC(t7_eobi_format_trading_style),
              T7_EOBI_TRADING_STYLE_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_trans_bkd_time,
            { T7_EOBI_TRANS_BKD_TIME_NAME,
              T7_EOBI_TRANS_BKD_TIME_FILTER,
              T7_EOBI_TRANS_BKD_TIME_TYPE,
              T7_EOBI_TRANS_BKD_TIME_DISPLAY,
              NULL,
              T7_EOBI_TRANS_BKD_TIME_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_transact_time,
            { T7_EOBI_TRANSACT_TIME_NAME,
              T7_EOBI_TRANSACT_TIME_FILTER,
              T7_EOBI_TRANSACT_TIME_TYPE,
              T7_EOBI_TRANSACT_TIME_DISPLAY,
              NULL,
              T7_EOBI_TRANSACT_TIME_MASK,
              T7_EOBI_TRANSACT_TIME_DESCRIPTION,
              HFILL } },
        { &hf_t7_eobi_trd_match_id,
            { T7_EOBI_TRD_MATCH_ID_NAME,
              T7_EOBI_TRD_MATCH_ID_FILTER,
              T7_EOBI_TRD_MATCH_ID_TYPE,
              T7_EOBI_TRD_MATCH_ID_DISPLAY,
              CF_FUNC(t7_eobi_format_nullable_uint32_0xffffffff),
              T7_EOBI_TRD_MATCH_ID_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_trd_reg_ts_execution_time,
            { T7_EOBI_TRD_REG_TS_EXECUTION_TIME_NAME,
              T7_EOBI_TRD_REG_TS_EXECUTION_TIME_FILTER,
              T7_EOBI_TRD_REG_TS_EXECUTION_TIME_TYPE,
              T7_EOBI_TRD_REG_TS_EXECUTION_TIME_DISPLAY,
              NULL,
              T7_EOBI_TRD_REG_TS_EXECUTION_TIME_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_trd_reg_ts_prev_time_priority,
            { T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_NAME,
              T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_FILTER,
              T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_TYPE,
              T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_DISPLAY,
              NULL,
              T7_EOBI_TRD_REG_TS_PREV_TIME_PRIORITY_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_trd_reg_ts_time_in,
            { T7_EOBI_TRD_REG_TS_TIME_IN_NAME,
              T7_EOBI_TRD_REG_TS_TIME_IN_FILTER,
              T7_EOBI_TRD_REG_TS_TIME_IN_TYPE,
              T7_EOBI_TRD_REG_TS_TIME_IN_DISPLAY,
              NULL,
              T7_EOBI_TRD_REG_TS_TIME_IN_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_trd_reg_ts_time_priority,
            { T7_EOBI_TRD_REG_TS_TIME_PRIORITY_NAME,
              T7_EOBI_TRD_REG_TS_TIME_PRIORITY_FILTER,
              T7_EOBI_TRD_REG_TS_TIME_PRIORITY_TYPE,
              T7_EOBI_TRD_REG_TS_TIME_PRIORITY_DISPLAY,
              NULL,
              T7_EOBI_TRD_REG_TS_TIME_PRIORITY_MASK,
              NULL,
              HFILL } },
        { &hf_t7_eobi_trd_type,
            { T7_EOBI_TRD_TYPE_NAME,
              T7_EOBI_TRD_TYPE_FILTER,
              T7_EOBI_TRD_TYPE_TYPE,
              T7_EOBI_TRD_TYPE_DISPLAY,
              CF_FUNC(t7_eobi_format_trd_type),
              T7_EOBI_TRD_TYPE_MASK,
              NULL,
              HFILL } },
    };

    static int *ett[] = {
        &ett_t7_eobi,
        &ett_t7_eobi_header,
        &ett_t7_eobi_message,
        &ett_t7_eobi_message_header_comp,
        &ett_t7_eobi_instrmt_leg_grp_comp,
        &ett_t7_eobi_related_instrument_grp_comp,
        &ett_t7_eobi_remaining_order_details_comp,
        &ett_t7_eobi_md_instrument_entry_grp_comp,
        &ett_t7_eobi_sec_mass_stat_grp_comp,
        &ett_t7_eobi_order_details_comp,
        &ett_t7_eobi_md_trade_entry_grp_comp,
        &ett_t7_eobi_md_instrument_entry_grp_comp_v131,
        &ett_t7_eobi_md_trade_entry_grp_comp_v131,
        &ett_t7_eobi_instrmt_leg_grp_comp_v130,
        &ett_t7_eobi_md_instrument_entry_grp_comp_v101,
        &ett_t7_eobi_sec_mass_stat_grp_comp_v101,
        &ett_t7_eobi_order_details_comp_v101,
        &ett_t7_eobi_sec_mass_stat_grp_comp_v91,
        &ett_t7_eobi_md_instrument_entry_grp_comp_v80,
        &ett_t7_eobi_instrmt_leg_grp_comp_v70,
        &ett_t7_eobi_md_instrument_entry_grp_comp_v61,
        &ett_t7_eobi_order_details_comp_v61,
        &ett_t7_eobi_md_trade_entry_grp_comp_v61,
        &ett_t7_eobi_md_instrument_entry_grp_comp_v50,
        &ett_t7_eobi_md_trade_entry_grp_comp_v50,
        &ett_t7_eobi_order_details_comp_v30,
        &ett_t7_eobi_eobi_header,
    };

    static ei_register_info ei[] = {
        { &ei_t7_eobi_length,
            { T7_EOBI_LENGTH_EXPERT_FILTER,
              T7_EOBI_LENGTH_EXPERT_GROUP,
              T7_EOBI_LENGTH_EXPERT_SEVERITY,
              T7_EOBI_LENGTH_EXPERT_SUMMARY,
              EXPFILL } },
    };

    proto_t7_eobi = proto_register_protocol(T7_EOBI_PROTOCOL_NAME, T7_EOBI_PROTOCOL_SHORT, T7_EOBI_PROTOCOL_FILTER);

    proto_register_field_array(proto_t7_eobi, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    expert_module_t *expert_t7_eobi = expert_register_protocol(proto_t7_eobi);
    expert_register_field_array(expert_t7_eobi, ei, array_length(ei));

    module_t *preferences = prefs_register_protocol(proto_t7_eobi, NULL);

    prefs_register_enum_preference(
        preferences,
        T7_EOBI_VERSION_PREFERENCE_NAME,
        T7_EOBI_VERSION_PREFERENCE_TITLE,
        T7_EOBI_VERSION_PREFERENCE_DESCRIPTION,
        &t7_eobi_pref_version,
        t7_eobi_pref_version_vals,
        false);

    prefs_register_enum_preference(
        preferences,
        T7_EOBI_ENVIRONMENT_PREFERENCE_NAME,
        T7_EOBI_ENVIRONMENT_PREFERENCE_TITLE,
        T7_EOBI_ENVIRONMENT_PREFERENCE_DESCRIPTION,
        &t7_eobi_pref_environment,
        t7_eobi_environment_vals,
        false);

    prefs_register_bool_preference(
        preferences,
        T7_EOBI_SHOW_STRUCTS_PREFERENCE_NAME,
        T7_EOBI_SHOW_STRUCTS_PREFERENCE_TITLE,
        T7_EOBI_SHOW_STRUCTS_PREFERENCE_DESCRIPTION,
        &t7_eobi_show_structs);

    prefs_register_bool_preference(
        preferences,
        T7_EOBI_SHOW_APPLICATION_MESSAGES_PREFERENCE_NAME,
        T7_EOBI_SHOW_APPLICATION_MESSAGES_PREFERENCE_TITLE,
        T7_EOBI_SHOW_APPLICATION_MESSAGES_PREFERENCE_DESCRIPTION,
        &t7_eobi_show_application_messages);

    prefs_register_bool_preference(
        preferences,
        T7_EOBI_SHOW_HEADERS_PREFERENCE_NAME,
        T7_EOBI_SHOW_HEADERS_PREFERENCE_TITLE,
        T7_EOBI_SHOW_HEADERS_PREFERENCE_DESCRIPTION,
        &t7_eobi_show_headers);

    prefs_register_bool_preference(
        preferences,
        T7_EOBI_SHOW_PADDING_PREFERENCE_NAME,
        T7_EOBI_SHOW_PADDING_PREFERENCE_TITLE,
        T7_EOBI_SHOW_PADDING_PREFERENCE_DESCRIPTION,
        &t7_eobi_show_padding);

    prefs_register_uint_preference(
        preferences,
        T7_EOBI_DECIMAL_PREFERENCE_NAME,
        T7_EOBI_DECIMAL_PREFERENCE_TITLE,
        T7_EOBI_DECIMAL_PREFERENCE_DESCRIPTION,
        10,
        &t7_eobi_pref_decimal_places);

    prefs_register_bool_preference(
        preferences,
        T7_EOBI_INDEXES_PREFERENCE_NAME,
        T7_EOBI_INDEXES_PREFERENCE_TITLE,
        T7_EOBI_INDEXES_PREFERENCE_DESCRIPTION,
        &t7_eobi_pref_show_indexes);

    t7_eobi_handle = register_dissector(T7_EOBI_PROTOCOL_FILTER, dissect_t7_eobi, proto_t7_eobi);
}

void
proto_reg_handoff_t7_eobi(void)
{
    heur_dissector_add("udp", dissect_t7_eobi_heur, "Eurex T7 Eobi over UDP",
        "t7_eobi_udp", proto_t7_eobi, HEURISTIC_ENABLE);

    dissector_add_for_decode_as("udp.port", t7_eobi_handle);
}
