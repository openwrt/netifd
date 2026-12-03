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
#define _GNU_SOURCE

#include <sys/ioctl.h>
#include <sys/stat.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "netifd.h"
#include "cgroup.h"

#define CGROUP_ROOT		"/sys/fs/cgroup"
#define CGROUP_PREFIX		"proto-"
#define PROC_ANCESTORS_MAX	16

/* struct pidfd_info (linux/pidfd.h clashes with the libc headers) */
struct netifd_pidfd_info {
	uint64_t mask;
	uint64_t cgroupid;
	uint32_t pid;
	uint32_t tgid;
	uint32_t ppid;
	uint32_t ruid;
	uint32_t rgid;
	uint32_t euid;
	uint32_t egid;
	uint32_t suid;
	uint32_t sgid;
	uint32_t fsuid;
	uint32_t fsgid;
	int32_t exit_code;
};

#define NETIFD_PIDFD_INFO_CGROUPID	(1ULL << 2)
#define NETIFD_PIDFD_GET_INFO		_IOWR(0xFF, 11, struct netifd_pidfd_info)

/* Let what is left of a protocol (e.g. an exit script) finish before killing it */
#define CGROUP_KILL_TIMEOUT	5000
/* Kill sooner while netifd exits, so it finishes before procd kills it */
#define CGROUP_EXIT_KILL_TIMEOUT	1000

struct cgroup_release {
	struct list_head list;
	struct uloop_fd events;
	struct uloop_timeout kill_timeout;
	char path[];
};

static char cgroup_base[PATH_MAX];
static LIST_HEAD(cgroup_releases);

static int
cgroup_file_open(const char *dir, const char *file, int flags)
{
	char path[PATH_MAX];

	if ((size_t) snprintf(path, sizeof(path), "%s/%s", dir, file) >= sizeof(path)) {
		errno = ENAMETOOLONG;
		return -1;
	}

	return open(path, flags | O_CLOEXEC);
}

static bool
cgroup_populated(int fd)
{
	char buf[128];
	ssize_t len;
	char *val;

	if (lseek(fd, 0, SEEK_SET) < 0)
		return false;

	len = read(fd, buf, sizeof(buf) - 1);
	if (len <= 0)
		return false;

	buf[len] = 0;
	val = strstr(buf, "populated ");

	return val && val[strlen("populated ")] == '1';
}

static void
cgroup_events_cb(struct uloop_fd *fd, unsigned int events)
{
	struct cgroup_release *r = container_of(fd, struct cgroup_release, events);

	if (cgroup_populated(fd->fd))
		return;

	uloop_timeout_cancel(&r->kill_timeout);
	uloop_fd_delete(&r->events);
	close(r->events.fd);
	if (rmdir(r->path))
		netifd_log_message(L_WARNING, "Failed to remove cgroup %s: %s\n",
				   r->path, strerror(errno));
	list_del(&r->list);
	free(r);

	netifd_exit_check();
}

static void
cgroup_kill(const char *path)
{
	int fd;

	fd = cgroup_file_open(path, "cgroup.kill", O_WRONLY);
	if (fd < 0)
		return;

	if (write(fd, "1", 1) != 1) {}
	close(fd);
}

static void
cgroup_kill_timeout_cb(struct uloop_timeout *t)
{
	struct cgroup_release *r = container_of(t, struct cgroup_release, kill_timeout);

	cgroup_kill(r->path);
}

/* Remove a cgroup once it is empty, killing what is left now or after a timeout */
static void
cgroup_remove(const char *path, bool kill_now)
{
	struct cgroup_release *r;
	int fd;

	if (kill_now)
		cgroup_kill(path);

	if (!rmdir(path) || errno != EBUSY)
		return;

	fd = cgroup_file_open(path, "cgroup.events", O_RDONLY);
	if (fd < 0)
		return;

	r = calloc(1, sizeof(*r) + strlen(path) + 1);
	if (!r) {
		close(fd);
		return;
	}

	strcpy(r->path, path);
	r->events.fd = fd;
	r->events.cb = cgroup_events_cb;
	r->kill_timeout.cb = cgroup_kill_timeout_cb;
	if (!kill_now)
		uloop_timeout_set(&r->kill_timeout, netifd_exiting() ?
				  CGROUP_EXIT_KILL_TIMEOUT : CGROUP_KILL_TIMEOUT);
	uloop_fd_add(&r->events, ULOOP_PRIORITY | ULOOP_ERROR_CB);
	list_add_tail(&r->list, &cgroup_releases);

	/* the last process may have exited before the fd was added */
	cgroup_events_cb(&r->events, 0);
}

static uint64_t
cgroup_id(const char *path)
{
	union {
		struct file_handle fh;
		char buf[sizeof(struct file_handle) + sizeof(uint64_t)];
	} handle = { .fh.handle_bytes = sizeof(uint64_t) };
	uint64_t id;
	int mount_id;

	/* the handle of a cgroup2 directory is its 64 bit id, st_ino may be cut */
	if (name_to_handle_at(AT_FDCWD, path, &handle.fh, &mount_id, 0) ||
	    handle.fh.handle_bytes != sizeof(id))
		return 0;

	memcpy(&id, handle.fh.f_handle, sizeof(id));

	return id;
}

void
netifd_cgroup_init(void)
{
	char line[PATH_MAX], path[PATH_MAX];
	struct dirent *e;
	struct stat st;
	DIR *dir;
	FILE *f;

	if (stat(CGROUP_ROOT "/cgroup.procs", &st))
		return;

	f = fopen("/proc/self/cgroup", "r");
	if (!f)
		return;

	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "0::", 3))
			continue;

		line[strcspn(line, "\n")] = 0;
		if ((size_t) snprintf(cgroup_base, sizeof(cgroup_base), CGROUP_ROOT "%s",
				      strcmp(line + 3, "/") ? line + 3 : "") >= sizeof(cgroup_base))
			cgroup_base[0] = 0;
		break;
	}
	fclose(f);

	if (!cgroup_base[0])
		return;

	/* remove the cgroups an earlier netifd left behind */
	dir = opendir(cgroup_base);
	if (!dir)
		return;

	while ((e = readdir(dir))) {
		if (e->d_type != DT_DIR || strncmp(e->d_name, CGROUP_PREFIX, strlen(CGROUP_PREFIX)))
			continue;

		if ((size_t) snprintf(path, sizeof(path), "%s/%s", cgroup_base,
				      e->d_name) < sizeof(path))
			cgroup_remove(path, true);
	}
	closedir(dir);
}

void
netifd_cgroup_create(struct netifd_process *proc)
{
	static unsigned int seq;
	const char *name = proc->log_prefix;
	char path[PATH_MAX];

	if (!cgroup_base[0])
		return;

	if (!name || strchr(name, '/'))
		name = "netifd";

	if ((size_t) snprintf(path, sizeof(path), "%s/" CGROUP_PREFIX "%s.%u",
			      cgroup_base, name, ++seq) >= sizeof(path))
		return;

	if (mkdir(path, 0755)) {
		netifd_log_message(L_WARNING, "Failed to create cgroup %s: %s\n",
				   path, strerror(errno));
		return;
	}

	proc->cgroup_id = cgroup_id(path);
	proc->cgroup_path = proc->cgroup_id ? strdup(path) : NULL;
	if (!proc->cgroup_path) {
		proc->cgroup_id = 0;
		rmdir(path);
	}
}

/* Move the calling process into the cgroup of proc, after the fork */
bool
netifd_cgroup_join(struct netifd_process *proc)
{
	bool ret;
	int fd;

	if (!proc->cgroup_path)
		return true;

	fd = cgroup_file_open(proc->cgroup_path, "cgroup.procs", O_WRONLY);
	if (fd < 0)
		return false;

	ret = write(fd, "0", 1) == 1;
	close(fd);

	return ret;
}

void
netifd_cgroup_release(struct netifd_process *proc)
{
	if (!proc->cgroup_path)
		return;

	cgroup_remove(proc->cgroup_path, false);
	free(proc->cgroup_path);
	proc->cgroup_path = NULL;
	proc->cgroup_id = 0;
}

/* Return whether a cgroup is still waiting to be removed */
bool
netifd_cgroup_busy(void)
{
	return !list_empty(&cgroup_releases);
}

/* Shorten the kill timeouts of the releases pending when netifd starts to exit */
void
netifd_cgroup_exit(void)
{
	struct cgroup_release *r;

	list_for_each_entry(r, &cgroup_releases, list) {
		if (r->kill_timeout.pending &&
		    uloop_timeout_remaining64(&r->kill_timeout) > CGROUP_EXIT_KILL_TIMEOUT)
			uloop_timeout_set(&r->kill_timeout, CGROUP_EXIT_KILL_TIMEOUT);
	}
}

static bool
proc_stat(pid_t pid, pid_t *ppid, unsigned long long *start)
{
	char path[32], buf[512], *p;
	ssize_t len;
	int fd;

	snprintf(path, sizeof(path), "/proc/%d/stat", pid);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;

	len = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (len <= 0)
		return false;

	buf[len] = 0;
	p = strrchr(buf, ')');
	if (!p)
		return false;

	/* the fields after the name: state, ppid ... starttime (22nd) */
	return sscanf(p + 2, "%*c %d %*d %*d %*d %*d %*u %*u %*u %*u %*u %*u %*u "
		      "%*d %*d %*d %*d %*d %*d %llu", ppid, start) == 2;
}

/* Return whether the process of a pidfd is proc, or in its cgroup or below it */
bool
netifd_process_has_caller(struct netifd_process *proc, int pidfd)
{
	struct netifd_pidfd_info info = { .mask = NETIFD_PIDFD_INFO_CGROUPID };
	unsigned long long start, parent_start;
	pid_t pid, ppid;
	int i;

	if (!proc->uloop.pending || pidfd < 0)
		return false;

	if (ioctl(pidfd, NETIFD_PIDFD_GET_INFO, &info))
		return false;

	if (proc->cgroup_id && (info.mask & NETIFD_PIDFD_INFO_CGROUPID) &&
	    info.cgroupid == proc->cgroup_id)
		return true;

	/* without a cgroup: walk up the parents, which started before their children */
	pid = info.pid;
	if (!proc_stat(pid, &ppid, &start))
		return false;

	for (i = 0; i < PROC_ANCESTORS_MAX; i++) {
		if (pid == proc->uloop.pid)
			return true;

		pid = ppid;
		if (pid <= 1 || !proc_stat(pid, &ppid, &parent_start) ||
		    parent_start > start)
			return false;

		start = parent_start;
	}

	return false;
}
