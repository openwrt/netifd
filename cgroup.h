/*
 * netifd - network interface daemon
 * Copyright (C) 2026 David Härdeman <david@hardeman.nu>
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
#ifndef __NETIFD_CGROUP_H
#define __NETIFD_CGROUP_H

#include "netifd.h"

#ifdef __linux__
void netifd_cgroup_init(void);
void netifd_cgroup_create(struct netifd_process *proc);
bool netifd_cgroup_join(struct netifd_process *proc);
void netifd_cgroup_release(struct netifd_process *proc);
bool netifd_cgroup_busy(void);
void netifd_cgroup_exit(void);

bool netifd_process_has_caller(struct netifd_process *proc, int pidfd);
#else
static inline void netifd_cgroup_init(void) {}
static inline void netifd_cgroup_create(struct netifd_process *proc) {}
static inline bool netifd_cgroup_join(struct netifd_process *proc) { return true; }
static inline void netifd_cgroup_release(struct netifd_process *proc) {}
static inline bool netifd_cgroup_busy(void) { return false; }
static inline void netifd_cgroup_exit(void) {}

/* Accept any caller: there is no way to tell the processes apart here */
static inline bool netifd_process_has_caller(struct netifd_process *proc, int pidfd)
{
	return true;
}
#endif

#endif
