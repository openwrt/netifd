/*
 * netifd - network interface daemon
 * Copyright (C) 2012 Felix Fietkau <nbd@openwrt.org>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2
 * as published by the Free Software Foundation
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <assert.h>
#include <errno.h>

#include "netifd.h"
#include "device.h"
#include "interface.h"
#include "system.h"
#include "ubus.h"

enum {
	BRIDGE_ATTR_PORTS,
	BRIDGE_ATTR_STP,
	BRIDGE_ATTR_FORWARD_DELAY,
	BRIDGE_ATTR_PRIORITY,
	BRIDGE_ATTR_IGMP_SNOOP,
	BRIDGE_ATTR_AGEING_TIME,
	BRIDGE_ATTR_HELLO_TIME,
	BRIDGE_ATTR_MAX_AGE,
	BRIDGE_ATTR_BRIDGE_EMPTY,
	BRIDGE_ATTR_MULTICAST_QUERIER,
	BRIDGE_ATTR_HASH_MAX,
	BRIDGE_ATTR_ROBUSTNESS,
	BRIDGE_ATTR_QUERY_INTERVAL,
	BRIDGE_ATTR_QUERY_RESPONSE_INTERVAL,
	BRIDGE_ATTR_LAST_MEMBER_INTERVAL,
	BRIDGE_ATTR_VLAN_FILTERING,
	BRIDGE_ATTR_VLANS,
	BRIDGE_ATTR_STP_KERNEL,
	BRIDGE_ATTR_STP_PROTO,
	BRIDGE_ATTR_MULTICAST_VLAN_SNOOPING,
	BRIDGE_ATTR_SNOOP_IGMP_VERSION,
	BRIDGE_ATTR_SNOOP_MLD_VERSION,
	__BRIDGE_ATTR_MAX
};

static const struct blobmsg_policy bridge_attrs[__BRIDGE_ATTR_MAX] = {
	[BRIDGE_ATTR_PORTS] = { "ports", BLOBMSG_TYPE_ARRAY },
	[BRIDGE_ATTR_STP] = { "stp", BLOBMSG_TYPE_BOOL },
	[BRIDGE_ATTR_FORWARD_DELAY] = { "forward_delay", BLOBMSG_TYPE_INT32 },
	[BRIDGE_ATTR_PRIORITY] = { "priority", BLOBMSG_TYPE_INT32 },
	[BRIDGE_ATTR_AGEING_TIME] = { "ageing_time", BLOBMSG_TYPE_INT32 },
	[BRIDGE_ATTR_HELLO_TIME] = { "hello_time", BLOBMSG_TYPE_INT32 },
	[BRIDGE_ATTR_MAX_AGE] = { "max_age", BLOBMSG_TYPE_INT32 },
	[BRIDGE_ATTR_IGMP_SNOOP] = { "igmp_snooping", BLOBMSG_TYPE_BOOL },
	[BRIDGE_ATTR_BRIDGE_EMPTY] = { "bridge_empty", BLOBMSG_TYPE_BOOL },
	[BRIDGE_ATTR_MULTICAST_QUERIER] = { "multicast_querier", BLOBMSG_TYPE_BOOL },
	[BRIDGE_ATTR_HASH_MAX] = { "hash_max", BLOBMSG_TYPE_INT32 },
	[BRIDGE_ATTR_ROBUSTNESS] = { "robustness", BLOBMSG_TYPE_INT32 },
	[BRIDGE_ATTR_QUERY_INTERVAL] = { "query_interval", BLOBMSG_TYPE_INT32 },
	[BRIDGE_ATTR_QUERY_RESPONSE_INTERVAL] = { "query_response_interval", BLOBMSG_TYPE_INT32 },
	[BRIDGE_ATTR_LAST_MEMBER_INTERVAL] = { "last_member_interval", BLOBMSG_TYPE_INT32 },
	[BRIDGE_ATTR_VLAN_FILTERING] = { "vlan_filtering", BLOBMSG_TYPE_BOOL },
	[BRIDGE_ATTR_VLANS] = { "vlans", BLOBMSG_TYPE_TABLE },
	[BRIDGE_ATTR_STP_KERNEL] = { "stp_kernel", BLOBMSG_TYPE_BOOL },
	[BRIDGE_ATTR_STP_PROTO] = { "stp_proto", BLOBMSG_TYPE_STRING },
	[BRIDGE_ATTR_MULTICAST_VLAN_SNOOPING] = { "multicast_vlan_snooping", BLOBMSG_TYPE_BOOL },
	[BRIDGE_ATTR_SNOOP_IGMP_VERSION] = { "snoop_igmp_version", BLOBMSG_TYPE_INT32 },
	[BRIDGE_ATTR_SNOOP_MLD_VERSION] = { "snoop_mld_version", BLOBMSG_TYPE_INT32 },
};

static const struct uci_blob_param_info bridge_attr_info[__BRIDGE_ATTR_MAX] = {
	[BRIDGE_ATTR_PORTS] = { .type = BLOBMSG_TYPE_STRING },
};

static const struct uci_blob_param_list bridge_attr_list = {
	.n_params = __BRIDGE_ATTR_MAX,
	.params = bridge_attrs,
	.info = bridge_attr_info,

	.n_next = 1,
	.next = { &device_attr_list },
};

enum {
	BRVLAN_ATTR_VID,
	BRVLAN_ATTR_LOCAL,
	BRVLAN_ATTR_LOCAL_PVID,
	BRVLAN_ATTR_PORTS,
	BRVLAN_ATTR_ALIAS,
	BRVLAN_ATTR_MCAST_SNOOPING,
	BRVLAN_ATTR_MCAST_QUERIER,
	__BRVLAN_ATTR_MAX,
};

static const struct blobmsg_policy bridge_vlan_attrs[__BRVLAN_ATTR_MAX] = {
	[BRVLAN_ATTR_VID] = { "vlan", BLOBMSG_TYPE_INT32 },
	[BRVLAN_ATTR_LOCAL] = { "local", BLOBMSG_TYPE_BOOL },
	[BRVLAN_ATTR_LOCAL_PVID] = { "local_pvid", BLOBMSG_TYPE_BOOL },
	[BRVLAN_ATTR_PORTS] = { "ports", BLOBMSG_TYPE_ARRAY },
	[BRVLAN_ATTR_ALIAS] = { "alias", BLOBMSG_TYPE_ARRAY },
	[BRVLAN_ATTR_MCAST_SNOOPING] = { "mcast_snooping", BLOBMSG_TYPE_BOOL },
	[BRVLAN_ATTR_MCAST_QUERIER] = { "mcast_querier", BLOBMSG_TYPE_BOOL },
};

static const struct uci_blob_param_info bridge_vlan_attr_info[__BRVLAN_ATTR_MAX] = {
	[BRVLAN_ATTR_PORTS] = { .type = BLOBMSG_TYPE_STRING },
	[BRVLAN_ATTR_ALIAS] = { .type = BLOBMSG_TYPE_STRING },
};

const struct uci_blob_param_list bridge_vlan_attr_list = {
	.n_params = __BRVLAN_ATTR_MAX,
	.params = bridge_vlan_attrs,
	.info = bridge_vlan_attr_info,
};

static struct blob_buf b;
static struct device *bridge_create(const char *name, struct device_type *devtype,
	struct blob_attr *attr);
static void bridge_config_init(struct device *dev);
static void bridge_free(struct device *dev);
static void bridge_stp_init(struct device *dev);
static void bridge_link_deleted(struct device *dev);
static void bridge_dump_info(struct device *dev, struct blob_buf *b);
static enum dev_change_type
bridge_reload(struct device *dev, struct blob_attr *attr,
	      struct blob_attr **tb_dev);

static struct device_type bridge_device_type = {
	.name = "bridge",
	.config_params = &bridge_attr_list,

	.bridge_capability = true,
	.bridge_vlans = true,
	.name_prefix = "br",

	.create = bridge_create,
	.config_init = bridge_config_init,
	.reload = bridge_reload,
	.free = bridge_free,
	.dump_info = bridge_dump_info,
	.stp_init = bridge_stp_init,
	.link_deleted = bridge_link_deleted,
};

struct bridge_state {
	struct device dev;
	device_state_cb set_state;

	struct blob_attr *config_data;
	struct bridge_config config;
	struct blob_attr *ports;
	bool active;
	bool force_active;
	bool has_vlans;
	bool vlan_filtering;
	bool vlans_configured;

	struct uloop_timeout retry;
	struct bridge_member *primary_port;
	struct vlist_tree members;
	int n_present;
	int n_failed;
};

/* in order of precedence, the last source wins */
enum bridge_vlan_src {
	BRIDGE_VLAN_SRC_HOTPLUG,
	BRIDGE_VLAN_SRC_CONFIG,
	__BRIDGE_VLAN_SRC_MAX
};

struct bridge_member_vlan {
	struct avl_node node;
	uint16_t vid;
	uint16_t flags;
	bool seen;
};

struct bridge_member_range {
	uint16_t start;
	uint16_t end;
	uint16_t flags;
};

struct bridge_member_vlans {
	struct avl_tree vlans;
	struct bridge_member_range *ranges;
	int n_ranges;
};

struct bridge_member {
	struct vlist_node node;
	struct bridge_state *bst;
	struct device_user dev;
	struct uloop_timeout check_timer;
	struct bridge_member_vlans vlans[__BRIDGE_VLAN_SRC_MAX];
	struct bridge_port_vlan *applied;
	int n_applied;
	bool present;
	bool active;
	bool set_ipv6;
	bool cfg_owned;
	bool hp_owned;
	bool hp_local;
	char name[];
};

#define BRIDGE_VLAN_FLAGS_UNKNOWN	0xffff

static int bridge_avl_cmp_u16(const void *k1, const void *k2, void *ptr)
{
	const uint16_t *i1 = k1, *i2 = k2;

	return *i1 - *i2;
}

static void
bridge_reset_primary(struct bridge_state *bst)
{
	struct bridge_member *bm;

	if (!bst->primary_port &&
	    (bst->dev.settings.flags & DEV_OPT_MACADDR))
		return;

	bst->primary_port = NULL;
	bst->dev.settings.flags &= ~DEV_OPT_MACADDR;
	vlist_for_each_element(&bst->members, bm, node) {
		uint8_t *macaddr;

		if (!bm->present)
			continue;

		bst->primary_port = bm;
		if (bm->dev.dev->settings.flags & DEV_OPT_MACADDR)
			macaddr = bm->dev.dev->settings.macaddr;
		else
			macaddr = bm->dev.dev->orig_settings.macaddr;
		memcpy(bst->dev.settings.macaddr, macaddr, 6);
		bst->dev.settings.flags |= DEV_OPT_MACADDR;
		return;
	}
}

static bool
bridge_vlan_port_flags(struct bridge_vlan *vlan, struct bridge_member *bm,
		       uint16_t *flags)
{
	const char *ifname = bm->dev.dev->ifname;
	int i;

	for (i = 0; i < vlan->n_ports; i++) {
		if (strcmp(vlan->ports[i].ifname, ifname) != 0)
			continue;

		*flags = vlan->ports[i].flags;
		return true;
	}

	return false;
}

static struct bridge_member_vlan *
bridge_member_vlan_find(struct bridge_member *bm, enum bridge_vlan_src src,
			uint16_t vid)
{
	struct bridge_member_vlan *mv;

	return avl_find_element(&bm->vlans[src].vlans, &vid, mv, node);
}

static bool
bridge_member_vid_tracked(struct bridge_member *bm, uint16_t vid)
{
	int i;

	for (i = 0; i < __BRIDGE_VLAN_SRC_MAX; i++)
		if (bridge_member_vlan_find(bm, i, vid))
			return true;

	return false;
}

static bool
bridge_member_range_find_vid(struct bridge_member_vlans *set, uint16_t vid,
			     uint16_t *flags)
{
	int i;

	for (i = set->n_ranges - 1; i >= 0; i--) {
		if (vid < set->ranges[i].start || vid > set->ranges[i].end)
			continue;

		*flags = set->ranges[i].flags;
		return true;
	}

	return false;
}

/*
 * The config source also wins over a hotplug vlan when it only has the vid
 * through a range.
 */
static bool
bridge_member_src_flags(struct bridge_member *bm, uint16_t vid, uint16_t *flags)
{
	struct bridge_member_vlan *mv;

	mv = bridge_member_vlan_find(bm, BRIDGE_VLAN_SRC_CONFIG, vid);
	if (!mv) {
		mv = bridge_member_vlan_find(bm, BRIDGE_VLAN_SRC_HOTPLUG, vid);
		if (!mv)
			return false;

		if (bridge_member_range_find_vid(&bm->vlans[BRIDGE_VLAN_SRC_CONFIG],
						 vid, flags))
			return true;
	}

	*flags = mv->flags;
	return true;
}

static bool
bridge_member_vlan_flags(struct bridge_member *bm, struct bridge_vlan *vlan,
			 uint16_t *flags)
{
	if (bridge_vlan_port_flags(vlan, bm, flags))
		return true;

	return bridge_member_src_flags(bm, vlan->vid, flags);
}

static bool
bridge_vlan_member_used(struct bridge_state *bst, uint16_t vid)
{
	struct bridge_member *bm;

	vlist_for_each_element(&bst->members, bm, node)
		if (bridge_member_vid_tracked(bm, vid))
			return true;

	return false;
}

static bool
bridge_member_authorized(struct bridge_member *bm)
{
	struct device *dev = bm->dev.dev;

	return !dev->settings.auth || dev->auth_status;
}

static bool
bridge_member_vlans_enabled(struct bridge_member *bm)
{
	if (!bm->present || !bm->active || !bm->bst->vlan_filtering)
		return false;

	return bridge_member_authorized(bm);
}

/*
 * Without bridge-vlan sections, vlan 1 stays the default vlan that the
 * kernel gives the bridge and its ports, so netifd does not change it.
 */
static bool
bridge_vlan_range_owned(struct bridge_state *bst, uint16_t *start, uint16_t end)
{
	if (bst->has_vlans || *start > 1)
		return true;

	*start = 2;
	return end >= 2;
}

/* the vlan that the bridge's own port is the untagged pvid member of */
static struct bridge_vlan *
bridge_local_pvid_vlan(struct bridge_state *bst)
{
	struct bridge_vlan *vlan;

	vlist_for_each_element(&bst->dev.vlans, vlan, node)
		if (vlan->local && vlan->local_pvid)
			return vlan;

	return NULL;
}

/*
 * A member hotplugged into the bridge itself that a bridge-vlan section does
 * not name joins the vlan of the bridge's own pvid untagged, as it would
 * through an 8021q device on top of the bridge, and the vlan is its pvid
 * unless a vlan of its own has an explicit pvid flag. A member that joins
 * through a vlan device has the vlan of that device only.
 */
static bool
bridge_member_local_flags(struct bridge_member *bm, struct bridge_vlan *vlan,
			  uint16_t *flags)
{
	if (!bm->hp_local || vlan != bridge_local_pvid_vlan(bm->bst))
		return false;

	*flags = BRVLAN_F_UNTAGGED;
	return true;
}

/*
 * The last vlan with an explicit pvid flag wins, otherwise the first
 * untagged one. This is the result of adding all vlans in order.
 */
static int
bridge_member_vlans_get(struct bridge_member *bm, struct bridge_port_vlan *vlans)
{
	struct bridge_vlan *vlan;
	uint16_t pvid = 0, untagged = 0, local = 0;
	uint16_t flags, vid;
	int i, n = 0;

	vlist_for_each_element(&bm->bst->dev.vlans, vlan, node) {
		vid = vlan->vid;
		if (!bridge_vlan_range_owned(bm->bst, &vid, vid))
			continue;

		if (!bridge_member_vlan_flags(bm, vlan, &flags)) {
			if (!bridge_member_local_flags(bm, vlan, &flags))
				continue;

			local = vlan->vid;
		}

		if (flags & BRVLAN_F_PVID)
			pvid = vlan->vid;
		else if (!untagged && (flags & BRVLAN_F_UNTAGGED))
			untagged = vlan->vid;

		vlans[n].vid = vlan->vid;
		vlans[n].flags = flags & ~BRVLAN_F_PVID;
		n++;
	}

	if (!pvid)
		pvid = local ? local : untagged;

	for (i = 0; i < n; i++)
		if (vlans[i].vid == pvid)
			vlans[i].flags |= BRVLAN_F_PVID;

	return n;
}

/*
 * Used after vlans in the range were written outside of the sync, so that
 * the next sync writes the wanted state of these vlans again.
 */
static void
bridge_member_vlans_invalidate(struct bridge_member *bm, uint16_t start,
			       uint16_t end)
{
	int i;

	for (i = 0; i < bm->n_applied; i++)
		if (bm->applied[i].vid >= start && bm->applied[i].vid <= end)
			bm->applied[i].flags = BRIDGE_VLAN_FLAGS_UNKNOWN;
}

static void
bridge_member_vlan_add(struct bridge_member *bm, const struct bridge_port_vlan *vlan)
{
	const struct bridge_port_vlan *old;

	old = bridge_port_vlan_find(bm->applied, bm->n_applied, vlan->vid);
	if (old && old->flags == vlan->flags)
		return;

	system_bridge_vlan(bm->dev.dev->ifname, vlan->vid, -1, true, vlan->flags);
}

static uint16_t
bridge_vlan_port_flags_parse(const char *s)
{
	uint16_t flags = BRVLAN_F_UNTAGGED;

	for (; *s; s++) {
		switch (*s) {
		case '*':
			flags |= BRVLAN_F_PVID;
			break;
		case 't':
			flags &= ~BRVLAN_F_UNTAGGED;
			break;
		}
	}

	return flags;
}

static uint16_t
bridge_vlan_hotplug_flags_parse(const char *s)
{
	uint16_t flags = 0;

	for (; *s; s++) {
		switch (*s) {
		case 'u':
			flags |= BRVLAN_F_UNTAGGED;
			fallthrough;
		case '*':
			flags |= BRVLAN_F_PVID;
			break;
		}
	}

	return flags;
}

static bool
bridge_vlan_entry_parse(struct blob_attr *attr, enum bridge_vlan_src src,
			struct bridge_member_range *r)
{
	bool config = src == BRIDGE_VLAN_SRC_CONFIG;
	unsigned int vid, vid_end;
	uint16_t flags;
	char *end;

	if (blobmsg_type(attr) != BLOBMSG_TYPE_STRING)
		return false;

	vid = strtoul(blobmsg_get_string(attr), &end, 0);
	vid_end = vid;
	if (!vid || vid > 4095)
		return false;

	if (*end == '-') {
		vid_end = strtoul(end + 1, &end, 0);
		if (vid_end < vid || vid_end > 4095)
			return false;
	}

	if (*end == ':')
		end++;
	else if (*end)
		return false;

	if (config)
		flags = bridge_vlan_port_flags_parse(end);
	else
		flags = bridge_vlan_hotplug_flags_parse(end);

	/* the kernel rejects a pvid flag on a range */
	if (vid_end > vid && (flags & BRVLAN_F_PVID)) {
		if (config)
			return false;

		flags &= ~BRVLAN_F_PVID;
	}

	r->start = vid;
	r->end = vid_end;
	r->flags = flags;

	return true;
}

/* the auth vlans that are on the port in its current auth state */
static struct blob_attr *
bridge_member_auth_vlans(struct bridge_member *bm)
{
	struct device *dev = bm->dev.dev;

	if (!dev->settings.auth)
		return NULL;

	return dev->auth_status ? dev->auth_vlans : dev->config_auth_vlans;
}

/*
 * The auth vlans, the ranges of the device, then of each source, in the
 * order in which they are written, so that the last one wins
 */
static void
bridge_member_ranges_walk(struct bridge_member *bm, int first_src,
			  void (*cb)(struct bridge_member *bm,
				     const struct bridge_member_range *r,
				     void *ctx),
			  void *ctx)
{
	struct blob_attr *auth = bridge_member_auth_vlans(bm), *cur;
	struct device *dev = bm->dev.dev;
	struct bridge_member_vlans *set;
	struct bridge_member_range r;
	size_t rem;
	int i, j;

	if (!first_src && auth &&
	    blobmsg_check_array(auth, BLOBMSG_TYPE_STRING) >= 0)
		blobmsg_for_each_attr(cur, auth, rem)
			if (bridge_vlan_entry_parse(cur, BRIDGE_VLAN_SRC_HOTPLUG,
						    &r))
				cb(bm, &r, ctx);

	for (i = 0; i < dev->n_extra_vlan && !first_src; i++) {
		r.start = dev->extra_vlan[i].start;
		r.end = dev->extra_vlan[i].end;
		r.flags = 0;
		cb(bm, &r, ctx);
	}

	for (i = first_src; i < __BRIDGE_VLAN_SRC_MAX; i++) {
		set = &bm->vlans[i];
		for (j = 0; j < set->n_ranges; j++)
			cb(bm, &set->ranges[j], ctx);
	}
}

struct bridge_range_flags {
	uint16_t vid;
	uint16_t flags;
	bool found;
};

static void
bridge_member_range_flags_cb(struct bridge_member *bm,
			     const struct bridge_member_range *r, void *ctx)
{
	struct bridge_range_flags *f = ctx;

	if (f->vid < r->start || f->vid > r->end)
		return;

	f->flags = r->flags;
	f->found = true;
}

static bool
bridge_member_range_flags(struct bridge_member *bm, uint16_t vid,
			  uint16_t *flags)
{
	struct bridge_range_flags f = { .vid = vid };

	bridge_member_ranges_walk(bm, 0, bridge_member_range_flags_cb, &f);
	*flags = f.flags;

	return f.found;
}

/* a range of the port can still need a vlan that is no longer tracked */
static void
bridge_member_vlan_del(struct bridge_member *bm, uint16_t vid)
{
	const char *ifname = bm->dev.dev->ifname;
	uint16_t flags;

	if (bm->active && bm->bst->vlan_filtering &&
	    bridge_member_range_flags(bm, vid, &flags))
		system_bridge_vlan(ifname, vid, -1, true, flags);
	else
		system_bridge_vlan(ifname, vid, -1, false, 0);
}

static void
bridge_member_vlan_sync(struct bridge_member *bm)
{
	struct bridge_port_vlan *vlans = NULL;
	int count = bm->bst->dev.vlans.avl.count;
	int i, n = 0;

	if (count && bridge_member_vlans_enabled(bm)) {
		vlans = calloc(count, sizeof(*vlans));
		if (!vlans)
			return;

		n = bridge_member_vlans_get(bm, vlans);
	}

	/* set the new pvid first, so that the port always has one */
	for (i = 0; i < n; i++)
		if (vlans[i].flags & BRVLAN_F_PVID)
			bridge_member_vlan_add(bm, &vlans[i]);

	for (i = 0; i < n; i++)
		if (!(vlans[i].flags & BRVLAN_F_PVID))
			bridge_member_vlan_add(bm, &vlans[i]);

	for (i = 0; i < bm->n_applied; i++)
		if (!bridge_port_vlan_find(vlans, n, bm->applied[i].vid))
			bridge_member_vlan_del(bm, bm->applied[i].vid);

	free(bm->applied);
	bm->applied = vlans;
	bm->n_applied = n;
}

static void
bridge_set_local_vlan_mcast(struct bridge_state *bst, struct bridge_vlan *vlan)
{
	struct bridge_config *cfg = &bst->config;
	bool snooping = true;
	bool querier = cfg->multicast_querier;

	if (!cfg->multicast_vlan_snooping)
		return;

	if (vlan->mcast_snooping >= 0)
		snooping = vlan->mcast_snooping;
	if (vlan->mcast_querier >= 0)
		querier = vlan->mcast_querier;

	system_bridge_vlan_mcast(bst->dev.ifname, vlan->vid, cfg, snooping, querier);
}

static void
bridge_set_local_vlan(struct bridge_state *bst, struct bridge_vlan *vlan, bool add)
{
	unsigned int flags = BRVLAN_F_SELF;
	uint16_t vid = vlan->vid;

	if ((!vlan->local && add) || !bridge_vlan_range_owned(bst, &vid, vid))
		return;

	if (add && vlan->local_pvid)
		flags |= BRVLAN_F_PVID | BRVLAN_F_UNTAGGED;

	system_bridge_vlan(bst->dev.ifname, vlan->vid, -1, add, flags);

	if (add)
		bridge_set_local_vlan_mcast(bst, vlan);
}

static void
bridge_set_local_vlans(struct bridge_state *bst, bool add)
{
	struct bridge_vlan *vlan;

	vlist_for_each_element(&bst->dev.vlans, vlan, node)
		bridge_set_local_vlan(bst, vlan, add);
}

static int
bridge_disable_member(struct bridge_member *bm, bool keep_dev)
{
	struct bridge_state *bst = bm->bst;
	bool release_first;

	if (!bm->present || !bm->active)
		return 0;

	bm->active = false;
	bridge_member_vlan_sync(bm);

	/*
	 * Release plain devices while still in the bridge, the reverse of
	 * joining. Not if that restores an MTU: DSA can copy it to the other
	 * ports of the bridge.
	 */
	release_first = !keep_dev && bm->dev.dev->type == &simple_device_type &&
			!(bm->dev.dev->orig_settings.flags & DEV_OPT_MTU);
	if (release_first)
		device_release(&bm->dev);

	system_bridge_delif(&bst->dev, bm->dev.dev);
	if (!keep_dev && !release_first)
		device_release(&bm->dev);

	if (bm->set_ipv6) {
		bm->set_ipv6 = false;
		bm->dev.dev->settings.ipv6 = 1;
		bm->dev.dev->settings.flags &= ~DEV_OPT_IPV6;
	}

	device_broadcast_event(&bst->dev, DEV_EVENT_TOPO_CHANGE);

	return 0;
}

static void bridge_stp_notify(struct bridge_state *bst)
{
	struct bridge_config *cfg = &bst->config;

	if (!cfg->stp || cfg->stp_kernel)
		return;

	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "name", bst->dev.ifname);
	if (cfg->stp_proto)
		blobmsg_add_string(&b, "proto", cfg->stp_proto);
	blobmsg_add_u32(&b, "forward_delay", cfg->forward_delay);
	blobmsg_add_u32(&b, "hello_time", cfg->hello_time);
	blobmsg_add_u32(&b, "max_age", cfg->max_age);
	if (cfg->flags & BRIDGE_OPT_AGEING_TIME)
		blobmsg_add_u32(&b, "ageing_time", cfg->ageing_time);
	blobmsg_add_u32(&b, "priority", cfg->priority);
	netifd_ubus_device_notify("stp_init", b.head, 1000);
}

static void
bridge_set_extra_vlans(struct bridge_state *bst, bool add)
{
	struct device *dev = &bst->dev;
	int i;

	for (i = 0; i < dev->n_extra_vlan; i++) {
		uint16_t start = dev->extra_vlan[i].start;

		if (bridge_vlan_range_owned(bst, &start, dev->extra_vlan[i].end))
			system_bridge_vlan(dev->ifname, start,
					   dev->extra_vlan[i].end, add,
					   BRVLAN_F_SELF);
	}
}

static void
bridge_enable_vlans(struct bridge_state *bst)
{
	/* delete default VLAN 1 */
	if (bst->has_vlans)
		system_bridge_vlan(bst->dev.ifname, 1, -1, false, BRVLAN_F_SELF);

	bridge_set_local_vlans(bst, true);
	bridge_set_extra_vlans(bst, true);
}

static int
bridge_enable_interface(struct bridge_state *bst)
{
	struct device *dev = &bst->dev;
	int ret;

	if (bst->active)
		return 0;

	bridge_stp_notify(bst);
	ret = system_bridge_addbr(dev, &bst->config);
	if (ret < 0)
		return ret;

	if (bst->vlan_filtering)
		bridge_enable_vlans(bst);

	bst->active = true;
	return 0;
}

static void
bridge_stp_init(struct device *dev)
{
	struct bridge_state *bst;

	bst = container_of(dev, struct bridge_state, dev);
	if (!bst->config.stp || !bst->active)
		return;

	bridge_stp_notify(bst);
	system_bridge_set_stp_state(&bst->dev, false);
	system_bridge_set_stp_state(&bst->dev, true);
}

static void
bridge_link_deleted(struct device *dev)
{
	struct bridge_state *bst = container_of(dev, struct bridge_state, dev);

	if (!bst->active)
		return;

	D(DEVICE, "Bridge '%s' was deleted by another process, restarting it", dev->ifname);
	/* bridge_set_down() must not delete a new bridge of this name; bridge_set_up() takes it over */
	bst->active = false;
	device_restart(dev);
}

static void
bridge_disable_interface(struct bridge_state *bst)
{
	if (!bst->active)
		return;

	system_bridge_delbr(&bst->dev);
	bst->active = false;
}

/*
 * A dynamic vlan (vlist version -1) is not part of the config. It exists
 * as long as member vlans of a source use it.
 */
static struct bridge_vlan *
bridge_vlan_get(struct bridge_state *bst, uint16_t vid, bool create)
{
	struct bridge_vlan *vlan;

	vlan = vlist_find(&bst->dev.vlans, &vid, vlan, node);
	if (vlan || !create)
		return vlan;

	vlan = calloc(1, sizeof(*vlan));
	if (!vlan)
		return NULL;

	vlan->vid = vid;
	vlan->local = true;
	vlist_add(&bst->dev.vlans, &vlan->node, &vlan->vid);
	vlan->node.version = -1;

	return vlan;
}

static void
bridge_member_vlan_untrack(struct bridge_member *bm,
			   struct bridge_member_vlans *set,
			   struct bridge_member_vlan *mv)
{
	struct bridge_state *bst = bm->bst;
	struct bridge_vlan *vlan;
	uint16_t vid = mv->vid;

	avl_delete(&set->vlans, &mv->node);
	free(mv);

	vlan = vlist_find(&bst->dev.vlans, &vid, vlan, node);
	if (!vlan || vlan->n_ports || vlan->node.version != -1 ||
	    bridge_vlan_member_used(bst, vid))
		return;

	vlist_delete(&bst->dev.vlans, &vlan->node);
}

static bool
bridge_member_vlan_track(struct bridge_member_vlans *set, uint16_t vid,
			 uint16_t flags)
{
	struct bridge_member_vlan *mv;

	mv = avl_find_element(&set->vlans, &vid, mv, node);
	if (mv) {
		mv->seen = true;
		if (mv->flags == flags)
			return false;

		mv->flags = flags;
		return true;
	}

	mv = calloc(1, sizeof(*mv));
	if (!mv)
		return false;

	mv->vid = vid;
	mv->flags = flags;
	mv->seen = true;
	mv->node.key = &mv->vid;
	avl_insert(&set->vlans, &mv->node);
	return true;
}

static struct bridge_member_range *
bridge_member_range_find(struct bridge_member_range *ranges, int n,
			 uint16_t start, uint16_t end)
{
	int i;

	for (i = 0; i < n; i++)
		if (ranges[i].start == start && ranges[i].end == end)
			return &ranges[i];

	return NULL;
}

static bool
__bridge_member_range_write(struct bridge_member *bm,
			    const struct bridge_member_range *r, bool add)
{
	uint16_t start = r->start;

	if (!bm->active || !bm->bst->vlan_filtering ||
	    !bridge_vlan_range_owned(bm->bst, &start, r->end))
		return false;

	system_bridge_vlan(bm->dev.dev->ifname, start, r->end, add,
			   add ? r->flags : 0);
	bridge_member_vlans_invalidate(bm, start, r->end);
	return true;
}

/* auth vlans use __bridge_member_range_write(), they apply without auth */
static bool
bridge_member_range_write(struct bridge_member *bm,
			  const struct bridge_member_range *r, bool add)
{
	if (!bridge_member_authorized(bm))
		return false;

	return __bridge_member_range_write(bm, r, add);
}

static void
bridge_member_range_add_cb(struct bridge_member *bm,
			   const struct bridge_member_range *r, void *ctx)
{
	bool *written = ctx;

	if (bridge_member_range_write(bm, r, true) && written)
		*written = true;
}

/*
 * Deleting a range can also remove vlans that another range of the port
 * still needs, so all of them are written again after a delete.
 */
static void
bridge_member_ranges_add(struct bridge_member *bm)
{
	bridge_member_ranges_walk(bm, 0, bridge_member_range_add_cb, NULL);
}

static bool
bridge_member_ranges_set(struct bridge_member *bm, struct bridge_member_vlans *set,
			 struct bridge_member_range *ranges, int n)
{
	struct bridge_member_range *old = set->ranges;
	int i, n_old = set->n_ranges;
	bool deleted = false, added = false, written = false;
	uint16_t vid;

	for (i = 0; i < n_old; i++) {
		if (bridge_member_range_find(ranges, n, old[i].start, old[i].end))
			continue;

		/* a single vlan that is now tracked is rewritten by the sync */
		vid = old[i].start;
		if (old[i].end == vid && bridge_member_vid_tracked(bm, vid)) {
			bridge_member_vlans_invalidate(bm, vid, vid);
			written = true;
			continue;
		}

		deleted |= bridge_member_range_write(bm, &old[i], false);
	}

	for (i = 0; i < n && !deleted && !added; i++) {
		struct bridge_member_range *prev;

		prev = bridge_member_range_find(old, n_old, ranges[i].start,
						ranges[i].end);
		added = !prev || prev->flags != ranges[i].flags;
	}

	free(old);
	set->ranges = ranges;
	set->n_ranges = n;

	/*
	 * A new range must not win over a later range of the same source or
	 * over a source that wins over this one, so all of them are written
	 * again in order.
	 */
	if (deleted)
		bridge_member_ranges_add(bm);
	else if (added)
		bridge_member_ranges_walk(bm, set - bm->vlans,
					  bridge_member_range_add_cb, &written);

	return deleted || written;
}

static struct blob_attr *
bridge_vlan_entries_pvid(struct blob_attr *vlans)
{
	struct blob_attr *cur, *pvid = NULL;
	struct bridge_member_range r;
	size_t rem;

	blobmsg_for_each_attr(cur, vlans, rem)
		if (bridge_vlan_entry_parse(cur, BRIDGE_VLAN_SRC_CONFIG, &r) &&
		    (r.flags & BRVLAN_F_PVID))
			pvid = cur;

	return pvid;
}

static void
bridge_member_vlans_set(struct bridge_member *bm, enum bridge_vlan_src src,
			struct blob_attr *vlans)
{
	struct bridge_member_vlans *set = &bm->vlans[src];
	struct bridge_member_range *ranges = NULL;
	struct bridge_member_vlan *mv, *tmp;
	struct blob_attr *cur, *pvid = NULL;
	struct bridge_vlan *vlan;
	bool changed = false;
	bool written;
	int n_ranges = 0;
	int n_vlans = 0;
	size_t rem;

	if (vlans) {
		n_vlans = blobmsg_check_array(vlans, BLOBMSG_TYPE_STRING);
		if (n_vlans < 0)
			return;
	}

	if (n_vlans) {
		ranges = calloc(n_vlans, sizeof(*ranges));
		if (!ranges)
			return;
	}

	if (src == BRIDGE_VLAN_SRC_CONFIG)
		pvid = bridge_vlan_entries_pvid(vlans);

	avl_for_each_element(&set->vlans, mv, node)
		mv->seen = false;

	blobmsg_for_each_attr(cur, vlans, rem) {
		struct bridge_member_range range;
		bool tracked;

		if (!bridge_vlan_entry_parse(cur, src, &range))
			continue;

		/* as in the kernel, the last pvid entry wins */
		if (pvid && cur != pvid)
			range.flags &= ~BRVLAN_F_PVID;

		tracked = range.end == range.start;
		vlan = bridge_vlan_get(bm->bst, range.start,
				       tracked && range.flags);
		if (vlan && tracked) {
			changed |= bridge_member_vlan_track(set, range.start,
							    range.flags);
			continue;
		}

		ranges[n_ranges++] = range;
	}

	avl_for_each_element_safe(&set->vlans, mv, node, tmp) {
		if (mv->seen)
			continue;

		bridge_member_vlan_untrack(bm, set, mv);
		changed = true;
	}

	written = bridge_member_ranges_set(bm, set, ranges, n_ranges);
	if (changed || written)
		bridge_member_vlan_sync(bm);
}

/* the caller syncs after all its changes */
static void
bridge_member_auth_vlans_write(struct bridge_member *bm, struct blob_attr *vlans,
			       bool add)
{
	struct bridge_member_range range;
	struct blob_attr *cur;
	size_t rem;

	if (!vlans || blobmsg_check_array(vlans, BLOBMSG_TYPE_STRING) < 0)
		return;

	blobmsg_for_each_attr(cur, vlans, rem)
		if (bridge_vlan_entry_parse(cur, BRIDGE_VLAN_SRC_HOTPLUG,
					    &range))
			__bridge_member_range_write(bm, &range, add);
}

static void
bridge_member_enable_vlans(struct bridge_member *bm)
{
	struct device *dev = bm->dev.dev;

	/* delete default VLAN 1 */
	if (bm->bst->has_vlans)
		system_bridge_vlan(dev->ifname, 1, -1, false, 0);

	if (dev->settings.auth && !dev->auth_status) {
		bridge_member_auth_vlans_write(bm, dev->config_auth_vlans, true);
		bridge_member_vlan_sync(bm);
		return;
	}

	if (dev->settings.auth)
		bridge_member_auth_vlans_write(bm, dev->config_auth_vlans, false);

	/* this also writes the auth vlans of an authorised port */
	bridge_member_ranges_add(bm);

	/*
	 * Enabling deleted vlan 1 and wrote the ranges again, which can
	 * overlap applied vlans, so the port state no longer matches what was
	 * applied before.
	 */
	bridge_member_vlans_invalidate(bm, 1, 4095);
	bridge_member_vlan_sync(bm);
}

static int
bridge_enable_member(struct bridge_member *bm)
{
	struct bridge_state *bst = bm->bst;
	bool added_early = false;
	struct device *dev;
	int ret;

	if (!bm->present)
		return 0;

	ret = bridge_enable_interface(bst);
	if (ret)
		goto error;

	/* Disable IPv6 for bridge members */
	if (!(bm->dev.dev->settings.flags & DEV_OPT_IPV6)) {
		bm->dev.dev->settings.ipv6 = 0;
		bm->dev.dev->settings.flags |= DEV_OPT_IPV6;
		bm->set_ipv6 = true;
	}

	/*
	 * Add plain devices before the claim, so they never stand outside the
	 * bridge with IPv6 disabled. Other types may be recreated by the claim,
	 * and one with an MTU must not join before the claim has set it: DSA can
	 * copy the MTU of a port that joins to the others.
	 */
	dev = bm->dev.dev;
	if (!bm->active && !dev->settings.auth &&
	    dev->type == &simple_device_type &&
	    !(dev->settings.flags & DEV_OPT_MTU)) {
		device_set_ifindex(dev, system_if_resolve(dev));
		if (dev->ifindex && !system_bridge_addif(&bst->dev, dev)) {
			bm->active = true;
			added_early = true;
		}
	}

	ret = device_claim(&bm->dev);
	if (ret < 0)
		goto error;

	dev = bm->dev.dev;
	if (dev->settings.auth && !bst->has_vlans && !dev->auth_status)
		return -1;

	if (!bm->active) {
		ret = system_bridge_addif(&bst->dev, bm->dev.dev);
		if (ret < 0) {
			D(DEVICE, "Bridge device %s could not be added", bm->dev.dev->ifname);
			goto error;
		}

		bm->active = true;
	}

	if (bst->vlan_filtering)
		bridge_member_enable_vlans(bm);

	device_set_present(&bst->dev, true);
	if (!dev->settings.auth || dev->auth_status)
		device_broadcast_event(&bst->dev, DEV_EVENT_TOPO_CHANGE);

	return 0;

error:
	if (added_early) {
		system_bridge_delif(&bst->dev, bm->dev.dev);
		bm->active = false;
	}
	bst->n_failed++;
	bm->present = false;
	bst->n_present--;
	device_release(&bm->dev);

	return ret;
}

static void
bridge_remove_member(struct bridge_member *bm)
{
	struct bridge_state *bst = bm->bst;

	if (!bm->present)
		return;

	if (bst->active)
		bridge_disable_member(bm, false);

	bm->present = false;
	bm->bst->n_present--;

	if (bm == bst->primary_port)
		bridge_reset_primary(bst);

	if (bst->config.bridge_empty)
		return;

	bst->force_active = false;
	if (bst->n_present == 0)
		device_set_present(&bst->dev, false);
}

static void
bridge_free_member(struct bridge_member *bm)
{
	struct device *dev = bm->dev.dev;
	struct bridge_member_vlans *set;
	struct bridge_member_vlan *mv;
	int i;

	bridge_remove_member(bm);

	for (i = 0; i < __BRIDGE_VLAN_SRC_MAX; i++) {
		set = &bm->vlans[i];
		while (!avl_is_empty(&set->vlans)) {
			mv = avl_first_element(&set->vlans, mv, node);
			bridge_member_vlan_untrack(bm, set, mv);
		}
	}

	device_remove_user(&bm->dev);
	uloop_timeout_cancel(&bm->check_timer);

	/*
	 * When reloading the config and moving a device from one bridge to
	 * another, the other bridge may have tried to claim this device
	 * before it was removed here.
	 * Ensure that claiming the device is retried by toggling its present
	 * state
	 */
	if (dev->present && !dev->active) {
		device_set_present(dev, false);
		device_set_present(dev, true);
	}

	free(bm->applied);
	for (i = 0; i < __BRIDGE_VLAN_SRC_MAX; i++)
		free(bm->vlans[i].ranges);
	free(bm);
}

static void
bridge_check_retry(struct bridge_state *bst)
{
	if (!bst->n_failed)
		return;

	uloop_timeout_set(&bst->retry, 100);
}

struct bridge_check_ranges {
	struct device_vlan_range *ranges;
	int n;
};

static void
bridge_member_check_range_cb(struct bridge_member *bm,
			     const struct bridge_member_range *r, void *ctx)
{
	struct bridge_check_ranges *c = ctx;

	c->ranges[c->n].start = r->start;
	c->ranges[c->n++].end = r->end;
}

static void
bridge_member_check_cb(struct uloop_timeout *t)
{
	struct bridge_check_ranges c = {};
	struct blob_attr *auth_vlans;
	struct bridge_member *bm;
	struct bridge_state *bst;
	struct device *dev;
	int i, n_auth = 0, n_ranges;
	int ret;

	bm = container_of(t, struct bridge_member, check_timer);
	bst = bm->bst;
	dev = bm->dev.dev;

	if (!bm->active || !bst->has_vlans)
		return;

	auth_vlans = bridge_member_auth_vlans(bm);
	if (auth_vlans)
		n_auth = blobmsg_check_array(auth_vlans, BLOBMSG_TYPE_STRING);
	if (n_auth < 0)
		n_auth = 0;

	n_ranges = dev->n_extra_vlan + n_auth + 1;
	for (i = 0; i < __BRIDGE_VLAN_SRC_MAX; i++)
		n_ranges += bm->vlans[i].n_ranges;

	c.ranges = calloc(n_ranges, sizeof(*c.ranges));
	if (!c.ranges)
		return;

	bridge_member_ranges_walk(bm, 0, bridge_member_check_range_cb, &c);

	ret = system_bridge_vlan_check(&bst->dev, dev->ifname, bm->applied,
				       bm->n_applied, c.ranges, c.n);
	free(c.ranges);
	if (ret <= 0)
		return;

	bridge_disable_member(bm, true);
	bridge_enable_member(bm);
}

static void
bridge_member_cb(struct device_user *dep, enum device_event ev)
{
	struct bridge_member *bm = container_of(dep, struct bridge_member, dev);
	struct bridge_state *bst = bm->bst;
	struct device *dev = dep->dev;

	switch (ev) {
	case DEV_EVENT_ADD:
		assert(!bm->present);

		bm->present = true;
		bst->n_present++;

		if (bst->n_present == 1)
			device_set_present(&bst->dev, true);
		fallthrough;
	case DEV_EVENT_AUTH_UP:
		if (!bst->dev.active)
			break;

		if (bridge_enable_member(bm))
			break;

		/*
		 * Adding a bridge member can overwrite the bridge mtu
		 * in the kernel, apply the bridge settings in case the
		 * bridge mtu is set
		 */
		system_if_apply_settings(&bst->dev, &bst->dev.settings,
					 DEV_OPT_MTU | DEV_OPT_MTU6);
		break;
	case DEV_EVENT_LINK_UP:
		if (!bst->has_vlans)
			break;

		if (dev->settings.auth)
			bridge_enable_member(bm);

		uloop_timeout_set(&bm->check_timer, 1000);
		break;
	case DEV_EVENT_LINK_DOWN:
		if (!dev->settings.auth)
			break;

		bridge_disable_member(bm, true);
		break;
	case DEV_EVENT_REMOVE:
		if (bm->hp_owned && !bm->cfg_owned && !dev->sys_present) {
			vlist_delete(&bst->members, &bm->node);
			return;
		}

		if (bm->present)
			bridge_remove_member(bm);

		break;
	default:
		return;
	}
}

static int
bridge_set_down(struct bridge_state *bst)
{
	struct bridge_member *bm;

	uloop_timeout_cancel(&bst->retry);
	bst->set_state(&bst->dev, false);

	vlist_for_each_element(&bst->members, bm, node)
		bridge_disable_member(bm, false);

	bridge_disable_interface(bst);

	return 0;
}

static bool
bridge_member_restore(struct bridge_member *bm)
{
	if (bm->present || !bm->dev.dev->present)
		return false;

	bm->present = true;
	bm->bst->n_present++;
	return true;
}

static int
bridge_set_up(struct bridge_state *bst)
{
	struct bridge_member *bm;
	int ret;

	bst->vlan_filtering = bst->config.vlan_filtering;
	bst->has_vlans = bst->vlan_filtering && bst->vlans_configured;
	vlist_for_each_element(&bst->members, bm, node)
		bridge_member_restore(bm);

	if (!bst->n_present) {
		if (!bst->force_active)
			return -ENOENT;

		ret = bridge_enable_interface(bst);
		if (ret)
			return ret;
	}

	bst->n_failed = 0;
	vlist_for_each_element(&bst->members, bm, node)
		bridge_enable_member(bm);
	bridge_check_retry(bst);

	if (!bst->force_active && !bst->n_present) {
		/* initialization of all member interfaces failed */
		bridge_disable_interface(bst);
		device_set_present(&bst->dev, false);
		return -ENOENT;
	}

	bridge_reset_primary(bst);
	ret = bst->set_state(&bst->dev, true);
	if (ret < 0)
		bridge_set_down(bst);

	return ret;
}

static void
bridge_member_range_del_cb(struct bridge_member *bm,
			   const struct bridge_member_range *r, void *ctx)
{
	bridge_member_range_write(bm, r, false);
}

/* the vlans of a bridge created without filtering */
static void
bridge_disable_vlans(struct bridge_state *bst)
{
	bool has_vlans = bst->has_vlans;
	struct bridge_member *bm;

	vlist_for_each_element(&bst->members, bm, node)
		bridge_member_ranges_walk(bm, 0, bridge_member_range_del_cb, NULL);

	bridge_set_local_vlans(bst, false);
	bridge_set_extra_vlans(bst, false);

	bst->vlan_filtering = false;
	bst->has_vlans = false;

	vlist_for_each_element(&bst->members, bm, node) {
		bridge_member_vlan_sync(bm);
		if (has_vlans && bm->active)
			system_bridge_vlan(bm->dev.dev->ifname, 1, -1, true,
					   BRVLAN_F_PVID | BRVLAN_F_UNTAGGED);
	}

	if (has_vlans)
		system_bridge_vlan(bst->dev.ifname, 1, -1, true,
				   BRVLAN_F_SELF | BRVLAN_F_PVID | BRVLAN_F_UNTAGGED);
}

static int
bridge_set_vlan_filtering(struct bridge_state *bst)
{
	bool val = bst->config.vlan_filtering;
	struct bridge_member *bm;
	int ret;

	ret = system_bridge_set_vlan_filtering(&bst->dev, &bst->config);
	if (ret)
		return ret;

	D(DEVICE, "Bridge %s vlan_filtering set to %d", bst->dev.ifname, val);
	if (!val) {
		bridge_disable_vlans(bst);
		return 0;
	}

	bst->vlan_filtering = true;
	bst->has_vlans = bst->vlans_configured;
	bridge_enable_vlans(bst);

	vlist_for_each_element(&bst->members, bm, node)
		if (bm->active)
			bridge_member_enable_vlans(bm);

	return 0;
}

static bool
bridge_has_auth_member(struct bridge_state *bst)
{
	struct bridge_member *bm;

	vlist_for_each_element(&bst->members, bm, node)
		if (bm->dev.dev->settings.auth)
			return true;

	return false;
}

static int
bridge_set_state(struct device *dev, bool up)
{
	struct bridge_state *bst;

	bst = container_of(dev, struct bridge_state, dev);

	if (up)
		return bridge_set_up(bst);
	else
		return bridge_set_down(bst);
}

static struct bridge_member *
bridge_alloc_member(struct bridge_state *bst, const char *name,
		    struct device *dev)
{
	struct bridge_member *bm;
	int i;

	bm = calloc(1, sizeof(*bm) + strlen(name) + 1);
	if (!bm)
		return NULL;

	bm->bst = bst;
	bm->dev.cb = bridge_member_cb;
	bm->check_timer.cb = bridge_member_check_cb;
	for (i = 0; i < __BRIDGE_VLAN_SRC_MAX; i++)
		avl_init(&bm->vlans[i].vlans, bridge_avl_cmp_u16, false, NULL);
	strcpy(bm->name, name);
	bm->dev.dev = dev;

	return bm;
}

static struct bridge_member *
bridge_insert_member(struct bridge_member *bm, const char *name)
{
	struct bridge_state *bst = bm->bst;

	vlist_add(&bst->members, &bm->node, bm->name);
	/*
	 * Need to look up the bridge member again as the above
	 * created pointer will be freed in case the bridge member
	 * already existed
	 */
	return vlist_find(&bst->members, name, bm, node);
}

static void
bridge_member_update(struct vlist_tree *tree, struct vlist_node *node_new,
		     struct vlist_node *node_old)
{
	struct bridge_member *bm;
	struct device *dev;

	if (node_new) {
		bm = container_of(node_new, struct bridge_member, node);

		if (node_old) {
			struct device *dev = bm->dev.dev;

			free(bm);

			bm = container_of(node_old, struct bridge_member, node);
			if (!dev || dev == bm->dev.dev)
				return;

			bridge_remove_member(bm);
			device_add_user(&bm->dev, dev);
			return;
		}

		dev = bm->dev.dev;
		bm->dev.dev = NULL;
		device_add_user(&bm->dev, dev);
	}


	if (node_old) {
		bm = container_of(node_old, struct bridge_member, node);
		bridge_free_member(bm);
	}
}


static void
bridge_add_member(struct bridge_state *bst, const char *name)
{
	struct bridge_member *bm;
	struct device *dev;

	dev = device_get(name, true);
	if (!dev)
		return;

	bm = bridge_alloc_member(bst, name, dev);
	if (!bm)
		return;

	bm = bridge_insert_member(bm, name);
	if (bm)
		bm->cfg_owned = true;
}

static int
__bridge_hotplug_add(struct device *dev, struct device *member,
		     struct blob_attr *vlan, bool local)
{
	struct bridge_state *bst = container_of(dev, struct bridge_state, dev);
	struct bridge_member *bm;
	bool new_entry = false;
	bool was_owned;

	bm = vlist_find(&bst->members, member->ifname, bm, node);
	if (!bm) {
		new_entry = true;
		bm = bridge_alloc_member(bst, member->ifname, member);
		if (!bm)
			return UBUS_STATUS_UNKNOWN_ERROR;

		bridge_member_vlans_set(bm, BRIDGE_VLAN_SRC_CONFIG,
					member->bridge_vlan);
	}

	/* set before the first sync, which gives a hotplug member its local vlan */
	was_owned = bm->hp_owned;
	bm->hp_owned = true;
	bm->hp_local = local;

	bridge_member_vlans_set(bm, BRIDGE_VLAN_SRC_HOTPLUG, vlan);
	if (new_entry)
		bridge_insert_member(bm, member->ifname);
	else if (!was_owned)
		bridge_member_vlan_sync(bm);

	return 0;
}

static int
bridge_hotplug_add(struct device *dev, struct device *member, struct blob_attr *vlan)
{
	return __bridge_hotplug_add(dev, member, vlan, true);
}

static int
bridge_hotplug_add_vlan(struct device *dev, struct device *member, struct blob_attr *vlan)
{
	return __bridge_hotplug_add(dev, member, vlan, false);
}

static int
bridge_hotplug_del(struct device *dev, struct device *member, struct blob_attr *vlan)
{
	struct bridge_state *bst = container_of(dev, struct bridge_state, dev);
	struct bridge_member *bm;
	bool was_local;

	bm = vlist_find(&bst->members, member->ifname, bm, node);
	if (!bm)
		return UBUS_STATUS_NOT_FOUND;

	was_local = bm->hp_local;
	bm->hp_owned = false;
	bm->hp_local = false;
	if (!bm->cfg_owned) {
		vlist_delete(&bst->members, &bm->node);
		return 0;
	}

	bridge_member_vlans_set(bm, BRIDGE_VLAN_SRC_HOTPLUG, NULL);
	if (was_local)
		bridge_member_vlan_sync(bm);

	return 0;
}

static int
bridge_hotplug_prepare(struct device *dev, struct device **bridge_dev)
{
	struct bridge_state *bst;

	if (bridge_dev)
		*bridge_dev = dev;

	bst = container_of(dev, struct bridge_state, dev);
	bst->force_active = true;
	device_set_present(&bst->dev, true);

	return 0;
}

static const struct device_hotplug_ops bridge_ops = {
	.prepare = bridge_hotplug_prepare,
	.add = bridge_hotplug_add,
	.add_vlan = bridge_hotplug_add_vlan,
	.del = bridge_hotplug_del
};

static void
bridge_free(struct device *dev)
{
	struct bridge_state *bst;

	bst = container_of(dev, struct bridge_state, dev);
	uloop_timeout_cancel(&bst->retry);
	vlist_flush_all(&bst->members);
	vlist_flush_all(&dev->vlans);

	system_bridge_delbr(dev);

	kvlist_free(&dev->vlan_aliases);
	free(bst->config_data);
	free(bst);
}

static void
bridge_dump_port(struct blob_buf *b, const char *ifname, uint16_t flags)
{
	bool tagged = !(flags & BRVLAN_F_UNTAGGED);
	bool pvid = (flags & BRVLAN_F_PVID);

	blobmsg_printf(b, NULL, "%s%s%s%s", ifname,
		tagged || pvid ? ":" : "",
		tagged ? "t" : "",
		pvid ? "*" : "");
}

static void
bridge_dump_vlan(struct blob_buf *b, struct bridge_state *bst,
		 struct bridge_vlan *vlan)
{
	struct bridge_member *bm;
	uint16_t flags;
	void *c, *p;
	int i;

	c = blobmsg_open_table(b, NULL);

	blobmsg_add_u32(b, "id", vlan->vid);
	blobmsg_add_u8(b, "local", vlan->local);
	blobmsg_add_u8(b, "local_pvid", vlan->local_pvid);
	if (vlan->mcast_snooping >= 0)
		blobmsg_add_u8(b, "mcast_snooping", vlan->mcast_snooping);
	if (vlan->mcast_querier >= 0)
		blobmsg_add_u8(b, "mcast_querier", vlan->mcast_querier);

	p = blobmsg_open_array(b, "ports");

	for (i = 0; i < vlan->n_ports; i++)
		bridge_dump_port(b, vlan->ports[i].ifname, vlan->ports[i].flags);

	vlist_for_each_element(&bst->members, bm, node) {
		if (bridge_vlan_port_flags(vlan, bm, &flags))
			continue;

		if (!bridge_member_src_flags(bm, vlan->vid, &flags) &&
		    !bridge_member_local_flags(bm, vlan, &flags))
			continue;

		bridge_dump_port(b, bm->name, flags);
	}

	blobmsg_close_array(b, p);

	blobmsg_close_table(b, c);
}

static void
bridge_dump_info(struct device *dev, struct blob_buf *b)
{
	struct bridge_config *cfg;
	struct bridge_state *bst;
	struct bridge_member *bm;
	struct bridge_vlan *vlan;
	void *list;
	void *c;

	bst = container_of(dev, struct bridge_state, dev);
	cfg = &bst->config;

	system_if_dump_info(dev, b);
	list = blobmsg_open_array(b, "bridge-members");

	vlist_for_each_element(&bst->members, bm, node) {
		if (bm->dev.dev->hidden)
			continue;

		blobmsg_add_string(b, NULL, bm->dev.dev->ifname);
	}

	blobmsg_close_array(b, list);

	c = blobmsg_open_table(b, "bridge-attributes");

	blobmsg_add_u8(b, "stp", cfg->stp);
	blobmsg_add_u32(b, "forward_delay", cfg->forward_delay);
	blobmsg_add_u32(b, "priority", cfg->priority);
	blobmsg_add_u32(b, "ageing_time", cfg->ageing_time);
	blobmsg_add_u32(b, "hello_time", cfg->hello_time);
	blobmsg_add_u32(b, "max_age", cfg->max_age);
	blobmsg_add_u8(b, "igmp_snooping", cfg->igmp_snoop);
	blobmsg_add_u8(b, "bridge_empty", cfg->bridge_empty);
	blobmsg_add_u8(b, "multicast_querier", cfg->multicast_querier);
	blobmsg_add_u8(b, "multicast_vlan_snooping", cfg->multicast_vlan_snooping);
	blobmsg_add_u32(b, "hash_max", cfg->hash_max);
	blobmsg_add_u32(b, "robustness", cfg->robustness);
	blobmsg_add_u32(b, "query_interval", cfg->query_interval);
	blobmsg_add_u32(b, "query_response_interval", cfg->query_response_interval);
	blobmsg_add_u32(b, "last_member_interval", cfg->last_member_interval);
	if (cfg->flags & BRIDGE_OPT_SNOOP_IGMP_VERSION)
		blobmsg_add_u32(b, "snoop_igmp_version", cfg->snoop_igmp_version);
	if (cfg->flags & BRIDGE_OPT_SNOOP_MLD_VERSION)
		blobmsg_add_u32(b, "snoop_mld_version", cfg->snoop_mld_version);
	blobmsg_add_u8(b, "vlan_filtering", cfg->vlan_filtering);
	blobmsg_add_u8(b, "stp_kernel", cfg->stp_kernel);
	if (cfg->stp_proto)
		blobmsg_add_string(b, "stp_proto", cfg->stp_proto);

	blobmsg_close_table(b, c);

	if (avl_is_empty(&dev->vlans.avl))
		return;

	list = blobmsg_open_array(b, "bridge-vlans");

	vlist_for_each_element(&bst->dev.vlans, vlan, node)
		bridge_dump_vlan(b, bst, vlan);

	blobmsg_close_array(b, list);
}

static void
bridge_add_option_member(struct device *dev, void *ctx)
{
	struct bridge_state *bst = ctx;

	if (dev == &bst->dev || !dev->bridge ||
	    strcmp(dev->bridge, bst->dev.ifname) != 0)
		return;

	bridge_add_member(bst, dev->ifname);
}

static void
bridge_config_init(struct device *dev)
{
	struct bridge_member *bm;
	struct bridge_state *bst;
	struct bridge_vlan *vlan;
	struct blob_attr *cur;
	size_t rem;
	int i;

	bst = container_of(dev, struct bridge_state, dev);

	if (bst->config.bridge_empty) {
		bst->force_active = true;
		device_set_present(&bst->dev, true);
	}

	bst->n_failed = 0;
	vlist_for_each_element(&bst->members, bm, node)
		bm->cfg_owned = false;

	vlist_update(&bst->members);
	if (bst->ports) {
		blobmsg_for_each_attr(cur, bst->ports, rem) {
			bridge_add_member(bst, blobmsg_data(cur));
		}
	}

	vlist_for_each_element(&bst->dev.vlans, vlan, node)
		for (i = 0; i < vlan->n_ports; i++)
			bridge_add_member(bst, vlan->ports[i].ifname);

	device_for_each(NULL, bridge_add_option_member, bst);

	vlist_for_each_element(&bst->members, bm, node)
		if (bm->hp_owned)
			bm->node.version = bst->members.version;

	vlist_flush(&bst->members);

	vlist_for_each_element(&bst->members, bm, node)
		bridge_member_vlans_set(bm, BRIDGE_VLAN_SRC_CONFIG,
					bm->dev.dev->bridge_vlan);

	bridge_check_retry(bst);
}

static int
bridge_vlan_alias_len(struct kvlist *kv, const void *data)
{
	return sizeof(unsigned int);
}

static void
bridge_vlan_add(struct device *dev, struct blob_attr *data)
{
	struct blob_attr *tb[__BRVLAN_ATTR_MAX];
	struct blob_attr *cur;
	struct bridge_vlan_port *port;
	struct bridge_vlan *vlan;
	unsigned int vid;
	char *name_buf;
	int name_len = 0;
	int n_ports = 0;
	size_t rem;

	blobmsg_parse_attr(bridge_vlan_attrs, __BRVLAN_ATTR_MAX, tb, data);

	if (!tb[BRVLAN_ATTR_VID])
		return;

	vid = blobmsg_get_u32(tb[BRVLAN_ATTR_VID]);
	if (!vid || vid > 4095)
		return;

	blobmsg_for_each_attr(cur, tb[BRVLAN_ATTR_PORTS], rem) {
		if (blobmsg_type(cur) != BLOBMSG_TYPE_STRING ||
		    !blobmsg_check_attr(cur, false))
			continue;

		name_len += strlen(blobmsg_get_string(cur)) + 1;
		n_ports++;
	}

	vlan = calloc(1, sizeof(*vlan) + n_ports * sizeof(*port) + name_len);
	if (!vlan)
		return;

	vlan->vid = vid;
	vlan->local = true;
	if (tb[BRVLAN_ATTR_LOCAL])
		vlan->local = blobmsg_get_bool(tb[BRVLAN_ATTR_LOCAL]);
	if (tb[BRVLAN_ATTR_LOCAL_PVID])
		vlan->local_pvid = blobmsg_get_bool(tb[BRVLAN_ATTR_LOCAL_PVID]);

	vlan->mcast_snooping = -1;
	if (tb[BRVLAN_ATTR_MCAST_SNOOPING])
		vlan->mcast_snooping = blobmsg_get_bool(tb[BRVLAN_ATTR_MCAST_SNOOPING]);

	vlan->mcast_querier = -1;
	if (tb[BRVLAN_ATTR_MCAST_QUERIER])
		vlan->mcast_querier = blobmsg_get_bool(tb[BRVLAN_ATTR_MCAST_QUERIER]);

	vlan->n_ports = n_ports;
	vlan->ports = port = (struct bridge_vlan_port *)&vlan[1];
	name_buf = (char *)&port[n_ports];

	blobmsg_for_each_attr(cur, tb[BRVLAN_ATTR_PORTS], rem) {
		char *sep;

		if (blobmsg_type(cur) != BLOBMSG_TYPE_STRING ||
		    !blobmsg_check_attr(cur, false))
			continue;

		port->ifname = name_buf;
		port->flags = BRVLAN_F_UNTAGGED;
		strcpy(name_buf, blobmsg_get_string(cur));

		sep = strchr(name_buf, ':');
		if (sep) {
			*sep = 0;
			port->flags = bridge_vlan_port_flags_parse(sep + 1);
		}

		name_buf += strlen(name_buf) + 1;
		port++;
	}

	blobmsg_for_each_attr(cur, tb[BRVLAN_ATTR_ALIAS], rem) {
		if (blobmsg_type(cur) != BLOBMSG_TYPE_STRING ||
		    !blobmsg_check_attr(cur, false))
			continue;

		kvlist_set(&dev->vlan_aliases, blobmsg_get_string(cur), &vid);
	}

	vlist_add(&dev->vlans, &vlan->node, &vlan->vid);
}

/*
 * A config vlan that the new config no longer has, but that member vlans
 * of a source still use, becomes a dynamic vlan instead of being flushed,
 * so that the bridge's own vid is not removed and added again. The pvid of
 * the bridge belongs to the config, so the bridge stays a tagged member.
 */
static void
bridge_vlan_keep_dynamic(struct bridge_state *bst, uint16_t vid)
{
	struct bridge_vlan *vlan;

	vlan = vlist_find(&bst->dev.vlans, &vid, vlan, node);
	if (!vlan || vlan->node.version == -1 ||
	    vlan->node.version == bst->dev.vlans.version)
		return;

	vlan->node.version = -1;
	vlan->n_ports = 0;

	if (!vlan->local_pvid)
		return;

	vlan->local_pvid = false;
	if (bst->vlan_filtering && bst->active)
		bridge_set_local_vlan(bst, vlan, true);
}

static void
bridge_vlans_set(struct bridge_state *bst, struct blob_attr *vlans)
{
	struct device *dev = &bst->dev;
	struct bridge_member_vlan *mv;
	struct bridge_member *bm;
	struct blob_attr *cur;
	size_t rem;
	int i;

	kvlist_free(&dev->vlan_aliases);
	vlist_update(&dev->vlans);
	blobmsg_for_each_attr(cur, vlans, rem)
		if (blobmsg_type(cur) == BLOBMSG_TYPE_TABLE)
			bridge_vlan_add(dev, cur);

	vlist_for_each_element(&bst->members, bm, node)
		for (i = 0; i < __BRIDGE_VLAN_SRC_MAX; i++)
			avl_for_each_element(&bm->vlans[i].vlans, mv, node)
				bridge_vlan_keep_dynamic(bst, mv->vid);

	vlist_flush(&dev->vlans);

	vlist_for_each_element(&bst->members, bm, node)
		bridge_member_vlan_sync(bm);

	device_broadcast_event(dev, DEV_EVENT_VLAN_UPDATE);
}

static bool
bridge_vlans_present(struct blob_attr **tb)
{
	return blobmsg_data_len(tb[BRIDGE_ATTR_VLANS]) > 0;
}

static void
bridge_apply_settings(struct bridge_state *bst, struct blob_attr **tb)
{
	struct bridge_config *cfg = &bst->config;
	struct blob_attr *cur;
	bool was_empty = cfg->bridge_empty;

	/* defaults */
	memset(cfg, 0, sizeof(*cfg));
	cfg->stp = false;
	cfg->stp_kernel = false;
	cfg->robustness = 2;
	cfg->igmp_snoop = false;
	cfg->multicast_querier = false;
	cfg->query_interval = 12500;
	cfg->query_response_interval = 1000;
	cfg->last_member_interval = 100;
	cfg->hash_max = 512;
	cfg->bridge_empty = false;
	cfg->priority = 0x7000;
	cfg->vlan_filtering = bridge_vlans_present(tb);

	cfg->forward_delay = 8;
	cfg->max_age = 10;
	cfg->hello_time = 1;

	if ((cur = tb[BRIDGE_ATTR_STP]))
		cfg->stp = blobmsg_get_bool(cur);

	if ((cur = tb[BRIDGE_ATTR_STP_KERNEL]))
		cfg->stp_kernel = blobmsg_get_bool(cur);

	if ((cur = tb[BRIDGE_ATTR_STP_PROTO]))
		cfg->stp_proto = blobmsg_get_string(cur);

	if ((cur = tb[BRIDGE_ATTR_FORWARD_DELAY]))
		cfg->forward_delay = blobmsg_get_u32(cur);

	if ((cur = tb[BRIDGE_ATTR_PRIORITY])) {
		uint32_t priority = blobmsg_get_u32(cur);

		if (priority <= 0xffff)
			cfg->priority = priority;
		else
			D(DEVICE, "Bridge priority %u not supported", priority);
	}

	if ((cur = tb[BRIDGE_ATTR_IGMP_SNOOP]))
		cfg->multicast_querier = cfg->igmp_snoop = blobmsg_get_bool(cur);

	if ((cur = tb[BRIDGE_ATTR_MULTICAST_QUERIER]))
		cfg->multicast_querier = blobmsg_get_bool(cur);

	if ((cur = tb[BRIDGE_ATTR_MULTICAST_VLAN_SNOOPING]))
		cfg->multicast_vlan_snooping = blobmsg_get_bool(cur);

	if ((cur = tb[BRIDGE_ATTR_HASH_MAX]))
		cfg->hash_max = blobmsg_get_u32(cur);

	if ((cur = tb[BRIDGE_ATTR_ROBUSTNESS])) {
		cfg->robustness = blobmsg_get_u32(cur);
		cfg->flags |= BRIDGE_OPT_ROBUSTNESS;
	}

	if ((cur = tb[BRIDGE_ATTR_QUERY_INTERVAL])) {
		cfg->query_interval = blobmsg_get_u32(cur);
		cfg->flags |= BRIDGE_OPT_QUERY_INTERVAL;
	}

	if ((cur = tb[BRIDGE_ATTR_QUERY_RESPONSE_INTERVAL])) {
		cfg->query_response_interval = blobmsg_get_u32(cur);
		cfg->flags |= BRIDGE_OPT_QUERY_RESPONSE_INTERVAL;
	}

	if ((cur = tb[BRIDGE_ATTR_LAST_MEMBER_INTERVAL])) {
		cfg->last_member_interval = blobmsg_get_u32(cur);
		cfg->flags |= BRIDGE_OPT_LAST_MEMBER_INTERVAL;
	}

	if ((cur = tb[BRIDGE_ATTR_SNOOP_IGMP_VERSION])) {
		cfg->snoop_igmp_version = blobmsg_get_u32(cur);
		if (cfg->snoop_igmp_version == 2 || cfg->snoop_igmp_version == 3)
			cfg->flags |= BRIDGE_OPT_SNOOP_IGMP_VERSION;
		else
			D(DEVICE, "Bridge snoop_igmp_version %d not supported", cfg->snoop_igmp_version);
	}

	if ((cur = tb[BRIDGE_ATTR_SNOOP_MLD_VERSION])) {
		cfg->snoop_mld_version = blobmsg_get_u32(cur);
		if (cfg->snoop_mld_version == 1 || cfg->snoop_mld_version == 2)
			cfg->flags |= BRIDGE_OPT_SNOOP_MLD_VERSION;
		else
			D(DEVICE, "Bridge snoop_mld_version %d not supported", cfg->snoop_mld_version);
	}

	if ((cur = tb[BRIDGE_ATTR_AGEING_TIME])) {
		cfg->ageing_time = blobmsg_get_u32(cur);
		cfg->flags |= BRIDGE_OPT_AGEING_TIME;
	}

	if ((cur = tb[BRIDGE_ATTR_HELLO_TIME]))
		cfg->hello_time = blobmsg_get_u32(cur);

	if ((cur = tb[BRIDGE_ATTR_MAX_AGE]))
		cfg->max_age = blobmsg_get_u32(cur);

	if ((cur = tb[BRIDGE_ATTR_BRIDGE_EMPTY]))
		cfg->bridge_empty = blobmsg_get_bool(cur);

	/* only revert the config driven force_active here; the hotplug
	 * prepare path sets it independently of the empty option */
	if (was_empty && !cfg->bridge_empty)
		bst->force_active = false;

	if ((cur = tb[BRIDGE_ATTR_VLAN_FILTERING]))
		cfg->vlan_filtering = blobmsg_get_bool(cur);

	bst->vlans_configured = bridge_vlans_present(tb);

	bst->dev.vlan_filtering = cfg->vlan_filtering;
}

static enum dev_change_type
bridge_reload(struct device *dev, struct blob_attr *attr,
	      struct blob_attr **tb_dev)
{
	struct blob_attr *tb_br[__BRIDGE_ATTR_MAX];
	enum dev_change_type ret = DEV_CONFIG_APPLIED;
	unsigned long live = (1 << BRIDGE_ATTR_PORTS) | (1 << BRIDGE_ATTR_VLANS) |
			     (1 << BRIDGE_ATTR_VLAN_FILTERING);
	struct bridge_state *bst;
	unsigned long diff[2] = {};

	BUILD_BUG_ON(sizeof(diff) < __BRIDGE_ATTR_MAX / BITS_PER_LONG);

	bst = container_of(dev, struct bridge_state, dev);
	attr = blob_memdup(attr);

	blobmsg_parse_attr(bridge_attrs, __BRIDGE_ATTR_MAX, tb_br, attr);

	if (tb_dev[DEV_ATTR_MACADDR])
		bst->primary_port = NULL;

	bst->ports = tb_br[BRIDGE_ATTR_PORTS];
	bridge_apply_settings(bst, tb_br);

	if (bst->config_data) {
		struct blob_attr *otb_br[__BRIDGE_ATTR_MAX];

		blobmsg_parse_attr(bridge_attrs, __BRIDGE_ATTR_MAX, otb_br, bst->config_data);

		uci_blob_diff(tb_br, otb_br, &bridge_attr_list, diff);
		if ((diff[0] & ~live) ||
		    bridge_vlans_present(tb_br) != bridge_vlans_present(otb_br)) {
			ret = DEV_CONFIG_RESTART;
			D(DEVICE, "Bridge %s attributes have changed, diff=[%lx %lx]",
			  dev->ifname, diff[1], diff[0]);
		} else if (bst->active &&
			   bst->vlan_filtering != bst->config.vlan_filtering &&
			   (bridge_has_auth_member(bst) ||
			    bridge_set_vlan_filtering(bst))) {
			ret = DEV_CONFIG_RESTART;
			D(DEVICE, "Bridge %s vlan_filtering has changed", dev->ifname);
		}

		dev->config_pending = true;
	}

	bridge_vlans_set(bst, tb_br[BRIDGE_ATTR_VLANS]);

	free(bst->config_data);
	bst->config_data = attr;
	return ret;
}

static void
bridge_retry_members(struct uloop_timeout *timeout)
{
	struct bridge_state *bst = container_of(timeout, struct bridge_state, retry);
	struct bridge_member *bm;

	bst->n_failed = 0;
	vlist_for_each_element(&bst->members, bm, node)
		if (bridge_member_restore(bm))
			bridge_enable_member(bm);
}

static void
bridge_vlan_update(struct vlist_tree *tree, struct vlist_node *node_new,
		   struct vlist_node *node_old)
{
	struct bridge_state *bst = container_of(tree, struct bridge_state, dev.vlans);
	struct bridge_vlan *vlan_new = NULL, *vlan_old = NULL;
	bool apply = bst->vlan_filtering && bst->active;

	if (node_old)
		vlan_old = container_of(node_old, struct bridge_vlan, node);
	if (node_new)
		vlan_new = container_of(node_new, struct bridge_vlan, node);

	if (apply && vlan_old &&
	    (!vlan_new || (vlan_old->local && !vlan_new->local)))
		bridge_set_local_vlan(bst, vlan_old, false);

	/* the kernel updates the flags of a vlan that the bridge already has */
	if (apply && vlan_new &&
	    (!vlan_old || !vlan_old->local || vlan_old->local_pvid != vlan_new->local_pvid ||
	     vlan_old->mcast_snooping != vlan_new->mcast_snooping ||
	     vlan_old->mcast_querier != vlan_new->mcast_querier))
		bridge_set_local_vlan(bst, vlan_new, true);

	bst->dev.config_pending = true;
	free(vlan_old);
}

static struct device *
bridge_create(const char *name, struct device_type *devtype,
	struct blob_attr *attr)
{
	struct bridge_state *bst;
	struct device *dev = NULL;

	bst = calloc(1, sizeof(*bst));
	if (!bst)
		return NULL;

	dev = &bst->dev;

	if (device_init(dev, devtype, name) < 0) {
		device_cleanup(dev);
		free(bst);
		return NULL;
	}

	dev->config_pending = true;
	bst->retry.cb = bridge_retry_members;

	bst->set_state = dev->set_state;
	dev->set_state = bridge_set_state;

	dev->hotplug_ops = &bridge_ops;

	vlist_init(&bst->members, avl_strcmp, bridge_member_update);
	bst->members.keep_old = true;

	vlist_init(&dev->vlans, bridge_avl_cmp_u16, bridge_vlan_update);
	kvlist_init(&dev->vlan_aliases, bridge_vlan_alias_len);

	device_init_config(dev, attr);

	return dev;
}

static void __init bridge_device_type_init(void)
{
	device_type_add(&bridge_device_type);
}
