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

void netifd_cgroup_init(void);
void netifd_cgroup_create(struct netifd_process *proc);
bool netifd_cgroup_join(struct netifd_process *proc);
void netifd_cgroup_release(struct netifd_process *proc);

bool netifd_process_has_caller(struct netifd_process *proc, int pidfd);

#endif
