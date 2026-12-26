// SPDX-License-Identifier: MIT
/*
 *
 * This file is part of ruri, with ABSOLUTELY NO WARRANTY.
 *
 * MIT License
 *
 * Copyright (c) 2022-2024 Moe-hacker
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 *
 *
 */
#include "include/ruri.h"
/*
 * This file provides rootless container support,
 * as ruri_run_rootless_chroot_container() needs some functions in chroot.c,
 * it's in chroot.c, not here.
 * This part need newuidmap and newgidmap binary,
 * that's the only runtime dependency for ruri, and it's optional.
 */
static int try_execvp(char *_Nonnull argv[])
{
	/*
	 * fork(2) and then execvp(3).
	 * Return the exit status of the child process.
	 */
	int pid = fork();
	if (pid == 0) {
		execvp(argv[0], argv);
		// If execvp(3) failed, exit as error status 114.
		exit(114);
	}
	int status = 0;
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status)) {
		return -1;
	}
	return WEXITSTATUS(status);
}
static int try_setup_idmap(pid_t ppid, uid_t uid, gid_t gid)
{
	/*
	 * Try to use `uidmap` suid binary to setup uid and gid map.
	 * If this function failed, we will use set_id_map() to setup the id map.
	 */
	struct RURI_ID_MAP id_map = ruri_get_idmap(uid, gid);
	// Failed to get /etc/subuid or /etc/subgid config for current user.
	if (id_map.gid_lower == 0 || id_map.uid_lower == 0) {
		return -1;
	}
	char ppid_text[128] = { '\0' };
	char uid_text[128] = { '\0' };
	char uid_lower[128] = { '\0' };
	char uid_count[128] = { '\0' };
	char gid_text[128] = { '\0' };
	char gid_lower[128] = { '\0' };
	char gid_count[128] = { '\0' };
	sprintf(ppid_text, "%d", ppid);
	sprintf(uid_text, "%d", id_map.uid);
	sprintf(uid_lower, "%d", id_map.uid_lower);
	sprintf(uid_count, "%d", id_map.uid_count);
	sprintf(gid_text, "%d", id_map.gid);
	sprintf(gid_lower, "%d", id_map.gid_lower);
	sprintf(gid_count, "%d", id_map.gid_count);
	// In fact I don't know how it works, but it works.
	// newuidmap pid 0 uid 1 1 uid_lower uid_count
	char *newuidmap[] = { "newuidmap", ppid_text, "0", uid_text, "1", "1", uid_lower, uid_count, NULL };
	if (try_execvp(newuidmap) != 0) {
		return -1;
	}
	// newgidmap pid 0 gid 1 1 gid_lower gid_count
	char *newgidmap[] = { "newgidmap", ppid_text, "0", gid_text, "1", "1", gid_lower, gid_count, NULL };
	if (try_execvp(newgidmap) != 0) {
		return -1;
	}
	return 0;
}
static void try_unshare(int flags)
{
	/*
	 * Try to use unshare(2),
	 * if failed, we just error() and exit.
	 */
	if (unshare(flags) == -1) {
		ruri_error("{red}Your device does not support some namespaces needed!\n");
	}
}
static void init_rootless_container(struct RURI_CONTAINER *_Nonnull container)
{
	/*
	 * For rootless container, the way to create/mount runtime dir/files is different.
	 * as we don't have the permission to mount sysfs and mknod(2),
	 * we need to bind-mount some dirs/files from host.
	 */
	mount(container->container_dir, container->container_dir, NULL, MS_BIND | MS_REC, NULL);
	chdir(container->container_dir);
	mkdir("./sys", S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP);
	mount("/sys", "./sys", NULL, MS_BIND | MS_REC, NULL);
	mkdir("./proc", S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP);
	mount("proc", "./proc", "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
	mkdir("./dev", S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP);
	mount("tmpfs", "./dev", "tmpfs", MS_NOSUID, "size=65536k,mode=755");
	if (ruri_has_dev(full)) {
		close(open("./dev/full", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP));
		mount("/dev/full", "./dev/full", NULL, MS_BIND, NULL);
	}
	if (ruri_has_dev(null)) {
		close(open("./dev/null", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP));
		mount("/dev/null", "./dev/null", NULL, MS_BIND, NULL);
	}
	if (ruri_has_dev(random)) {
		close(open("./dev/random", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP));
		mount("/dev/random", "./dev/random", NULL, MS_BIND, NULL);
	}
	if (ruri_has_dev(urandom)) {
		close(open("./dev/urandom", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP));
		mount("/dev/urandom", "./dev/urandom", NULL, MS_BIND, NULL);
	}
	if (ruri_has_dev(zero)) {
		close(open("./dev/zero", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP));
		mount("/dev/zero", "./dev/zero", NULL, MS_BIND, NULL);
	}
	if (ruri_has_dev(kvm)) {
		close(open("./dev/kvm", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP));
		mount("/dev/kvm", "./dev/kvm", NULL, MS_BIND, NULL);
	}
	if (ruri_has_dev(gunyah)) {
		close(open("./dev/gunyah", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP));
		mount("/dev/gunyah", "./dev/gunyah", NULL, MS_BIND, NULL);
	}
	if (ruri_has_dev(gzvm)) {
		close(open("./dev/gzvm", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP));
		mount("/dev/gzvm", "./dev/gzvm", NULL, MS_BIND, NULL);
	}
	if (ruri_has_dev(ntsync)) {
		close(open("./dev/ntsync", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP));
		mount("/dev/ntsync", "./dev/ntsync", NULL, MS_BIND, NULL);
	}
	if (ruri_has_dev(devpts)) {
		mkdir("./dev/pts", S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP);
		mount("devpts", "./dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "newinstance,gid=5,mode=620,ptmxmode=666,max=1024");
		symlink("./dev/pts/ptmx", "./dev/ptmx");
	}
	symlink("/proc/self/fd", "./dev/fd");
	symlink("/proc/self/fd/0", "./dev/stdin");
	symlink("/proc/self/fd/1", "./dev/stdout");
	symlink("/proc/self/fd/2", "./dev/stderr");
	symlink("./dev/null", "./dev/tty0");
	if (ruri_has_dev(tty)) {
		close(open("./dev/tty", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP));
		mount("/dev/tty", "./dev/tty", NULL, MS_BIND, NULL);
	} else {
		symlink("./dev/null", "./dev/tty");
	}
	if (ruri_has_dev(console)) {
		close(open("./dev/console", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP));
		mount("/dev/console", "./dev/console", NULL, MS_BIND, NULL);
	} else {
		symlink("./dev/null", "./dev/console");
	}
	if (ruri_has_dev(devshm)) {
		char *devshm_options = NULL;
		if (container->memory == NULL) {
			devshm_options = strdup("mode=1777");
		} else {
			devshm_options = ruri_malloc(strlen(container->memory) + strlen("mode=1777") + 114);
			sprintf(devshm_options, "size=%s,mode=1777", container->memory);
		}
		mkdir("./dev/shm", S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP);
		mount("tmpfs", "./dev/shm", "tmpfs", MS_NOSUID | MS_NOEXEC | MS_NODEV, devshm_options);
		free(devshm_options);
	}
	if (ruri_has_dev(net_tun)) {
		mkdir("./dev/net", S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP);
		close(open("./dev/net/tun", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP));
		mount("/dev/net/tun", "./dev/net/tun", NULL, MS_BIND, NULL);
	}
	// Mount other char devices.
	if (container->char_devs[0] != NULL) {
		for (int i = 0; true; i += 3) {
			if (container->char_devs[i] == NULL) {
				break;
			}
			ruri_mkdirs(container->char_devs[i], 0666);
			rmdir(container->char_devs[i]);
			char host_dev[PATH_MAX] = { '\0' };
			sprintf(host_dev, "/dev/%s", container->char_devs[i]);
			char container_dev[PATH_MAX] = { '\0' };
			sprintf(container_dev, "./dev/%s", container->char_devs[i]);
			close(open(container_dev, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IROTH | S_IWOTH | S_IRGRP | S_IWGRP));
			mount(host_dev, container_dev, NULL, MS_BIND, NULL);
		}
	}
	mount("binfmt_misc", "./proc/sys/fs/binfmt_misc", "binfmt_misc", 0, NULL);
	if (!ruri_flag(no_mask_paths)) {
		// Protect some dirs in /proc and /sys.
		mount("./proc/bus", "./proc/bus", NULL, MS_BIND | MS_REC, NULL);
		mount("./proc/bus", "./proc/bus", NULL, MS_BIND | MS_RDONLY | MS_REMOUNT, NULL);
		mount("./proc/fs", "./proc/fs", NULL, MS_BIND | MS_REC, NULL);
		mount("./proc/fs", "./proc/fs", NULL, MS_BIND | MS_RDONLY | MS_REMOUNT, NULL);
		mount("./proc/irq", "./proc/irq", NULL, MS_BIND | MS_REC, NULL);
		mount("./proc/irq", "./proc/irq", NULL, MS_BIND | MS_RDONLY | MS_REMOUNT, NULL);
		mount("./proc/sys", "./proc/sys", NULL, MS_BIND | MS_REC, NULL);
		mount("./proc/sys", "./proc/sys", NULL, MS_BIND | MS_RDONLY | MS_REMOUNT, NULL);
		mount("./proc/sys-trigger", "./proc/sys-trigger", NULL, MS_BIND | MS_REC, NULL);
		mount("./proc/sys-trigger", "./proc/sys-trigger", NULL, MS_BIND | MS_RDONLY | MS_REMOUNT, NULL);
		mount("tmpfs", "./proc/asound", "tmpfs", MS_RDONLY, NULL);
		mount("tmpfs", "./proc/acpi", "tmpfs", MS_RDONLY, NULL);
		mount("/dev/null", "./proc/kcore", "", MS_BIND, NULL);
		mount("/dev/null", "./proc/keys", "", MS_BIND, NULL);
		mount("/dev/null", "./proc/latency_stats", "", MS_BIND, NULL);
		mount("/dev/null", "./proc/timer_list", "", MS_BIND, NULL);
		mount("/dev/null", "./proc/timer_stats", "", MS_BIND, NULL);
		mount("/dev/null", "./proc/sched_debug", "", MS_BIND, NULL);
		mount("/dev/null", "/proc/sysrq-trigger", "", MS_BIND, NULL);
		mount("tmpfs", "./proc/scsi", "tmpfs", MS_RDONLY, NULL);
		mount("tmpfs", "./sys/firmware", "tmpfs", MS_RDONLY, NULL);
		mount("tmpfs", "./sys/devices/virtual/powercap", "tmpfs", MS_RDONLY, NULL);
		mount("tmpfs", "./sys/block", "tmpfs", MS_RDONLY, NULL);
		mount("tmpfs", "/sys/kernel/debug", "tmpfs", MS_RDONLY, NULL);
		mount("tmpfs", "./sys/module", "tmpfs", MS_RDONLY, NULL);
		mount("tmpfs", "./sys/class/net", "tmpfs", MS_RDONLY, NULL);
		mount("tmpfs", "./sys/fs/cgroup", "tmpfs", MS_RDONLY, NULL);
		mount("/dev/null", "./sys/class/tty/console/active", NULL, MS_BIND, NULL);
	}
}
static void set_id_map(uid_t uid, gid_t gid)
{
	/*
	 * If try_setup_idmap() failed, this function will be called,
	 * to setup the uid and gid map.
	 * NOTE: command like `su` or `apt` will run failed if we use this function.
	 */
	// Set uid map.
	char uid_map[32] = { "\0" };
	sprintf(uid_map, "0 %d 1\n", uid);
	int uidmap_fd = open("/proc/self/uid_map", O_RDWR | O_CLOEXEC);
	if (uidmap_fd < 0) {
		ruri_warn_on_error(1, 0, true, "{red}Failed to open /proc/self/uid_map, maybe you need to install uidmap package and configure /etc/subuid and /etc/subgid?\n");
		ruri_error("{red}Failed to open /proc/self/uid_map\n");
	}
	if (write(uidmap_fd, uid_map, strlen(uid_map)) < 0) {
		close(uidmap_fd);
		ruri_warn_on_error(1, 0, true, "{red}Failed to write to /proc/self/uid_map, maybe you need to install uidmap package and configure /etc/subuid and /etc/subgid?\n");
		ruri_error("{red}Failed to write to /proc/self/uid_map\n");
	}
	close(uidmap_fd);
	// Set gid map.
	int setgroups_fd = open("/proc/self/setgroups", O_RDWR | O_CLOEXEC);
	if (setgroups_fd < 0) {
		ruri_warn_on_error(1, 0, true, "{red}Failed to open /proc/self/setgroups, maybe you need to install uidmap package and configure /etc/subuid and /etc/subgid?\n");
		ruri_error("{red}Failed to open /proc/self/setgroups\n");
	}
	write(setgroups_fd, "deny\n", 5);
	close(setgroups_fd);
	char gid_map[32] = { "\0" };
	sprintf(gid_map, "0 %d 1\n", gid);
	int gidmap_fd = open("/proc/self/gid_map", O_RDWR | O_CLOEXEC);
	if (gidmap_fd < 0) {
		ruri_warn_on_error(1, 0, true, "{red}Failed to open /proc/self/gid_map, maybe you need to install uidmap package and configure /etc/subuid and /etc/subgid?\n");
		ruri_error("{red}Failed to open /proc/self/gid_map\n");
	}
	if (write(gidmap_fd, gid_map, strlen(gid_map)) < 0) {
		close(gidmap_fd);
		ruri_warn_on_error(1, 0, true, "{red}Failed to write to /proc/self/gid_map, maybe you need to install uidmap package and configure /etc/subuid and /etc/subgid?\n");
		ruri_error("{red}Failed to write to /proc/self/gid_map\n");
	}
	close(gidmap_fd);
	// Maybe needless.
	setuid(0);
	setgid(0);
	setgroups_fd = open("/proc/self/setgroups", O_RDWR | O_CLOEXEC);
	if (setgroups_fd < 0) {
		// It's fine.
		return;
	}
	write(setgroups_fd, "allow", 5);
	close(setgroups_fd);
}
static void mount_rootfs(struct RURI_CONTAINER *_Nonnull container)
{
	/*
	 * Mount rootfs of container.
	 * It will be called before chroot(2)/pivot_root(2).
	 * Rootfs (/) is the first mountpoint.
	 * Rootfs can also be block device or image file.
	 */
	// Mount rootfs.
	if (container->rootfs_source != NULL) {
		if (ruri_trymount(container->rootfs_source, container->container_dir, 0) != 0) {
			ruri_error("{red}Error: failed to mount rootfs QwQ\n");
		}
		char *mountflag = ruri_cut_mount_flags(container->rootfs_source);
		char *source = container->rootfs_source;
		if (mountflag) {
			source = source + strlen(mountflag);
			free(mountflag);
		}
		if (!strncmp(source, "TMPFS:", strlen("TMPFS:"))) {
			// Create a .ruri_wait lock file in rootfs.
			char lock_file[PATH_MAX] = { '\0' };
			sprintf(lock_file, "%s/.ruri_wait", container->container_dir);
			int lock_fd = open(lock_file, O_CREAT | O_RDWR | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP | S_IROTH | S_IWOTH);
			if (lock_fd < 0) {
				ruri_error("{red}Error: failed to create lock file in rootfs QwQ\n");
			}
			// Write pid_out to the lock file.
			char pid_out[32] = { '\0' };
			sprintf(pid_out, "%d", container->pid_out);
			write(lock_fd, pid_out, strlen(pid_out));
			close(lock_fd);
			// Loop access() the lock file until it is removed by the container.
			while (access(lock_file, F_OK) == 0) {
				// Sleep 0.1s
				usleep(100000);
			}
		}
		container->ns_pid = container->pid_out;
		// We need to store container info after mounting rootfs, as the mount point will cover the container_dir.
		if (!ruri_flag(just_chroot) && !ruri_flag(no_rurienv)) {
			ruri_store_info(container);
		}
	}
}
void ruri_run_rootless_container(struct RURI_CONTAINER *_Nonnull container)
{
	/*
	 * Setup namespaces and run rootless container.
	 */
	ruri_proc_mark(RURI_CHROOT);
	ruri_check_container_dir(container->container_dir);
	prctl(PR_SET_DUMPABLE, 1);
	if (!ruri_flag(no_rurienv)) {
		ruri_read_info(container, container->container_dir);
	}
	// Close rurienv_fd, we can reopen it later if needed.
	if (ruri_env_fd(-1) >= 0) {
		close(ruri_env_fd(-1));
		ruri_env_fd(-114);
	}
	bool container_initlized = false;
	if (container->ns_pid > 0) {
		container_initlized = true;
	}
	uid_t uid = geteuid();
	gid_t gid = getegid();
	bool set_id_map_succeed = false;
	pid_t ppid = getpid();
	// We fork() a new child process, and then,
	// parent process will call unshare(2) to be the owner of a new user ns,
	// then, we can use the child process to call `newuidmap` and `newgidmap`,
	// to change the parent process's id map.
	int sync_pipe[2] = { -1, -1 };
	if (container->ns_pid < 0) {
		if (pipe2(sync_pipe, O_CLOEXEC) == -1) {
			ruri_error("{red}Failed to create sync pipe for userns setup\n");
		}
	}
	pid_t pid_1 = fork();
	if (pid_1 > 0) {
		if (container->ns_pid < 0) {
			close(sync_pipe[0]);
			// Enable user namespace.
			try_unshare(CLONE_NEWUSER);
			prctl(PR_SET_DUMPABLE, 1);
			if (write(sync_pipe[1], "1", 1) != 1) {
				close(sync_pipe[1]);
				ruri_error("{red}Failed to signal child for idmap setup\n");
			}
			close(sync_pipe[1]);
			int stat = 0;
			waitpid(pid_1, &stat, 0);
			if (WEXITSTATUS(stat) == 0) {
				set_id_map_succeed = true;
			}
		} else {
			char user_ns[PATH_MAX] = { '\0' };
			sprintf(user_ns, "/proc/%d/ns/user", container->ns_pid);
			int user_ns_fd = open(user_ns, O_RDONLY | O_CLOEXEC);
			if (user_ns_fd < 0) {
				ruri_error("{red}Failed to open %s\n", user_ns);
			}
			if (setns(user_ns_fd, CLONE_NEWUSER) == -1) {
				ruri_error("{red}Failed to setns(2) to %s\n", user_ns);
			}
			set_id_map_succeed = true;
			waitpid(pid_1, NULL, 0);
		}
	} else if (pid_1 == 0) {
		if (container->ns_pid < 0) {
			close(sync_pipe[1]);
			char ready[2] = { '\0' };
			ssize_t n = read(sync_pipe[0], ready, 1);
			close(sync_pipe[0]);
			if (n != 1) {
				exit(1);
			}
			int stat = try_setup_idmap(ppid, uid, gid);
			exit(stat);
		} else {
			exit(0);
		}
	} else {
		ruri_error("{red}Fork error QwQ?\n");
	}
	if (container->ns_pid > 0 && set_id_map_succeed) {
		char mnt_ns[PATH_MAX] = { '\0' };
		sprintf(mnt_ns, "/proc/%d/ns/mnt", container->ns_pid);
		int mnt_ns_fd = open(mnt_ns, O_RDONLY | O_CLOEXEC);
		if (mnt_ns_fd < 0) {
			ruri_error("{red}Failed to open %s\n", mnt_ns);
		}
		if (setns(mnt_ns_fd, CLONE_NEWNS) == -1) {
			ruri_error("{red}Failed to setns(2) to %s\n", mnt_ns);
		}
		close(mnt_ns_fd);
		char pid_ns[PATH_MAX] = { '\0' };
		sprintf(pid_ns, "/proc/%d/ns/pid", container->ns_pid);
		int pid_ns_fd = open(pid_ns, O_RDONLY | O_CLOEXEC);
		if (pid_ns_fd < 0) {
			ruri_error("{red}Failed to open %s\n", pid_ns);
		}
		if (setns(pid_ns_fd, CLONE_NEWPID) == -1) {
			ruri_error("{red}Failed to setns(2) to %s\n", pid_ns);
		}
		close(pid_ns_fd);
		char uts_ns[PATH_MAX] = { '\0' };
		sprintf(uts_ns, "/proc/%d/ns/uts", container->ns_pid);
		int uts_ns_fd = open(uts_ns, O_RDONLY | O_CLOEXEC);
		if (uts_ns_fd < 0) {
			ruri_warn_on_error(1, 0, !ruri_flag(disable_warnings), "{yellow}Warning: seems that uts namespace is not supported on this device QwQ{clear}\n");
		} else {
			if (setns(uts_ns_fd, CLONE_NEWUTS) == -1) {
				ruri_error("{red}Failed to setns(2) to %s\n", uts_ns);
			}
		}
		close(uts_ns_fd);
		char ipc_ns[PATH_MAX] = { '\0' };
		sprintf(ipc_ns, "/proc/%d/ns/ipc", container->ns_pid);
		int ipc_ns_fd = open(ipc_ns, O_RDONLY | O_CLOEXEC);
		if (ipc_ns_fd < 0) {
			ruri_warn_on_error(1, 0, !ruri_flag(disable_warnings), "{yellow}Warning: seems that ipc namespace is not supported on this device QwQ{clear}\n");
		} else {
			if (setns(ipc_ns_fd, CLONE_NEWIPC) == -1) {
				ruri_error("{red}Failed to setns(2) to %s\n", ipc_ns);
			}
		}
		close(ipc_ns_fd);
		char cgroup_ns[PATH_MAX] = { '\0' };
		sprintf(cgroup_ns, "/proc/%d/ns/cgroup", container->ns_pid);
		int cgroup_ns_fd = open(cgroup_ns, O_RDONLY | O_CLOEXEC);
		if (cgroup_ns_fd < 0) {
			ruri_warn_on_error(1, 0, !ruri_flag(disable_warnings), "{yellow}Warning: seems that cgroup namespace is not supported on this device QwQ{clear}\n");
		} else {
			if (setns(cgroup_ns_fd, CLONE_NEWCGROUP) == -1) {
				ruri_error("{red}Failed to setns(2) to %s\n", cgroup_ns);
			}
		}
		close(cgroup_ns_fd);
		char time_ns[PATH_MAX] = { '\0' };
		sprintf(time_ns, "/proc/%d/ns/time", container->ns_pid);
		int time_ns_fd = open(time_ns, O_RDONLY | O_CLOEXEC);
		if (time_ns_fd < 0) {
			ruri_warn_on_error(1, 0, !ruri_flag(disable_warnings), "{yellow}Warning: seems that time namespace is not supported on this device QwQ{clear}\n");
		} else {
			if (setns(time_ns_fd, CLONE_NEWTIME) == -1) {
				ruri_error("{red}Failed to setns(2) to %s\n", time_ns);
			}
		}
		close(time_ns_fd);
		// Join net ns.
		// This action will be forced.
		char net_ns_file[PATH_MAX] = { '\0' };
		sprintf(net_ns_file, "%s%d%s", "/proc/", container->ns_pid, "/ns/net");
		// Check if the net_ns file is same with our /proc/self/ns/net, if same, we don't need to setns(2) again.
		char self_net_ns[PATH_MAX] = { '\0' };
		char target_net_ns[PATH_MAX] = { '\0' };
		readlink("/proc/self/ns/net", self_net_ns, PATH_MAX);
		readlink(net_ns_file, target_net_ns, PATH_MAX);
		if (strcmp(self_net_ns, target_net_ns) != 0) {
			int net_ns_fd = open(net_ns_file, O_RDONLY | O_CLOEXEC);
			if (net_ns_fd < 0) {
				ruri_warn_on_error(1, 0, !ruri_flag(disable_warnings), "{yellow}Warning: seems that network namespace is not supported on this device QwQ{clear}\n");
			} else {
				if (setns(net_ns_fd, CLONE_NEWNET) == -1) {
					ruri_warn_on_error(1, 0, !ruri_flag(disable_warnings), "{yellow}Warning: seems that network namespace is not supported on this device QwQ{clear}\n");
				}
			}
			close(net_ns_fd);
		}
	} else {
		if (ruri_flag(is_health_check)) {
			ruri_error("{red}Health check should not run when container is not initialized QwQ\n");
		}
		// We need to own mount namespace.
		try_unshare(CLONE_NEWNS);
		// Seems we need to own a new pid namespace for mount procfs.
		try_unshare(CLONE_NEWPID);
		if (unshare(CLONE_NEWUTS) == -1) {
			ruri_warn_on_error(1, 0, !ruri_flag(disable_warnings), "{yellow}Warning: seems that uts namespace is not supported on this device QwQ{clear}\n");
		}
		if (unshare(CLONE_NEWIPC) == -1) {
			ruri_warn_on_error(1, 0, !ruri_flag(disable_warnings), "{yellow}Warning: seems that ipc namespace is not supported on this device QwQ{clear}\n");
		}
		if (unshare(CLONE_NEWCGROUP) == -1) {
			ruri_warn_on_error(1, 0, !ruri_flag(disable_warnings), "{yellow}Warning: seems that cgroup namespace is not supported on this device QwQ{clear}\n");
		}
		if (unshare(CLONE_NEWTIME) == -1) {
			if (container->timens_realtime_offset != 0 || container->timens_monotonic_offset != 0) {
				ruri_error("{red}Failed to unshare time namespace QwQ\n");
			}
			if (ruri_flag(disable_warnings)) {
				ruri_warn_on_error(1, 0, !ruri_flag(disable_warnings), "{yellow}Warning: seems that time namespace is not supported on this device QwQ{clear}\n");
			}
		}
		if (container->timens_monotonic_offset != 0) {
			int fd = open("/proc/self/timens_offsets", O_WRONLY | O_CLOEXEC);
			char buf[1024] = { '\0' };
			sprintf(buf, _Generic((time_t)0, long: "monotonic %ld 0", long long: "monotonic %lld 0", default: "monotonic %ld 0"), container->timens_monotonic_offset);
			write(fd, buf, strlen(buf));
			close(fd);
		}
		if (container->timens_realtime_offset != 0) {
			int fd = open("/proc/self/timens_offsets", O_WRONLY | O_CLOEXEC);
			char buf[1024] = { '\0' };
			sprintf(buf, _Generic((time_t)0, long: "boottime %ld 0", long long: "boottime %lld 0", default: "boottime %ld 0"), container->timens_realtime_offset);
			write(fd, buf, strlen(buf));
			close(fd);
		}
		if (unshare(CLONE_SYSVSEM) == -1) {
			ruri_warn_on_error(1, 0, !ruri_flag(disable_warnings), "{yellow}Warning: seems that semaphore namespace is not supported on this device QwQ{clear}\n");
		}
		if (unshare(CLONE_FS) == -1) {
			ruri_warn_on_error(1, 0, !ruri_flag(disable_warnings), "{yellow}Warning: seems that we could not unshare filesystem information with child process QwQ{clear}\n");
		}
		if (ruri_flag(empty_net_ns)) {
			if (unshare(CLONE_NEWNET) == -1) {
				ruri_error("{red}--no-network detected, but failed to unshare network namespace QwQ\n");
			}
		}
	}
	if (!set_id_map_succeed) {
		if (container->command[0] == NULL) {
			ruri_warn_on_error(1, 0, !ruri_flag(disable_warnings), "\n{yellow}Warning: failed to setup id map for user namespace, command like su will run failed QwQ\n");
			container->command[0] = "sh";
			container->command[1] = NULL;
		}
	}
	// fork(2) into new namespaces we created.
	int sync_pipe_2[2] = { -1, -1 };
	if (pipe2(sync_pipe_2, O_CLOEXEC) == -1) {
		ruri_error("{red}Failed to create sync pipe for child process\n");
	}
	pid_t pid = fork();
	if (pid > 0) {
		// Reopen rurienv_fd, as we closed it before.
		if (ruri_flag(outside_rurienv)) {
			int fd = open(ruri_feature_flag(RURI_QUERY_FLAG, NULL, offsetof(struct RURI_FLAGS, outside_rurienv)), O_RDWR | O_CLOEXEC);
			if (fd >= 0) {
				ruri_env_fd(fd);
			} else {
				ruri_error("{red}Error: failed to open outside_rurienv fd QwQ\n");
			}
		}
		// close read end of pipe.
		close(sync_pipe_2[0]);
		if (!set_id_map_succeed) {
			ruri_warn_on_error(1, 0, !ruri_flag(disable_warnings), "\n{yellow}Check if uidmap is installed and /etc/subuid and /etc/subgid are configured on your host, command like su will run failed without uidmap.\n");
			set_id_map(uid, gid);
		}
		container->ns_pid = pid;
		if (!ruri_flag(no_rurienv) && !container_initlized && !ruri_flag(just_chroot)) {
			// We do not store info if rootfs_source is set, as it will be done in mount_rootfs().
			if (!container->rootfs_source) {
				ruri_store_info(container);
			}
		} else {
			if (!ruri_flag(disable_warnings) && !container_initlized) {
				ruri_warn_on_error(1, 0, !ruri_flag(disable_warnings), "\n{base}NS PID:{green} %d\n", container->ns_pid);
			}
		}
		if (!ruri_flag(wait_before_exec)) {
			ruri_pid_file_write(RURI_PID_FILE_PID, container->ns_pid);
		}
		// Write YOUR_PID_OUT_{PID} to the pipe.
		char pid_text[32] = { '\0' };
		sprintf(pid_text, "YOUR_PID_OUT_%d", container->ns_pid);
		if (write(sync_pipe_2[1], pid_text, strlen(pid_text)) != (ssize_t)strlen(pid_text)) {
			close(sync_pipe_2[1]);
			ruri_error("{red}Failed to write to sync pipe for child process\n");
		}
		close(sync_pipe_2[1]);
		// Wait for child process to exit.
		int stat = 0;
		waitpid(pid, &stat, 0);
		usleep(200);
		// Write exit status to pid_fd.
		if (WIFEXITED(stat)) {
			ruri_pid_file_write(RURI_PID_FILE_EXITED, WEXITSTATUS(stat));
		} else if (WIFSIGNALED(stat)) {
			ruri_pid_file_write(RURI_PID_FILE_SIGNALED, 128 + WTERMSIG(stat));
		} else {
			ruri_pid_file_write(RURI_PID_FILE_UNKNOWN, 0);
		}
		// Wait pidfile lock.
		if (ruri_flag(wait_pidfile_lock)) {
			close(ruri_pid_file_fd(-1));
			if (container->pid_file != NULL) {
				ruri_pid_file_wait_lock(container->pidfile_lock_fd);
			}
		}
		if (WIFEXITED(stat)) {
			exit(WEXITSTATUS(stat));
		}
		if (WIFSIGNALED(stat)) {
			exit(128 + WTERMSIG(stat));
		}
		exit(EXIT_FAILURE);
	} else if (pid < 0) {
		ruri_error("{red}Fork error QwQ?\n");
	} else {
		// Close rurienv_fd if it's open.
		if (ruri_env_fd(-1) >= 0) {
			close(ruri_env_fd(-1));
			ruri_env_fd(-114);
		}
		close(sync_pipe_2[1]);
		char pid_text[32] = { '\0' };
		ssize_t n = read(sync_pipe_2[0], pid_text, 31);
		close(sync_pipe_2[0]);
		if (n <= 0) {
			ruri_error("{red}Failed to read from sync pipe for child process\n");
		}
		pid_text[n] = '\0';
		if (strncmp(pid_text, "YOUR_PID_OUT_", 13) != 0) {
			ruri_warn_on_error(1, 0, !ruri_flag(disable_warnings), "{yellow}Warning: failed to read YOUR_PID_OUT from sync pipe for child process QwQ{clear}\n");
		}
		char *endptr = NULL;
		container->pid_out = strtol(pid_text + 13, &endptr, 10);
		if (*endptr != '\0') {
			ruri_error("{red}Failed to parse PID from sync pipe for child process\n");
		}
		// Write RURI_PID_{PID} to the timeout_pid_fd.
		if (container->timeout_pid_fd >= 0) {
			char pid_str[64] = { 0 };
			snprintf(pid_str, sizeof(pid_str), "RURI_PID_%d", container->pid_out);
			write(container->timeout_pid_fd, pid_str, strlen(pid_str));
			close(container->timeout_pid_fd);
		}
		// Init rootless container.
		mount_rootfs(container);
		if (!ruri_flag(just_chroot)) {
			init_rootless_container(container);
		}
		prctl(PR_SET_DUMPABLE, 0);
		ruri_run_rootless_chroot_container(container);
	}
}
