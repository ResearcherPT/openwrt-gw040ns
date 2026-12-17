/* SPDX-License-Identifier: GPL-2.0-only */
#include "xpon_wan_contract.h"
#include "xpon_wan_core.h"
#include "xpon_wan_openwrt.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <syslog.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/time.h>
#include <unistd.h>

#include <libubox/blobmsg.h>
#include <libubox/uloop.h>

struct xw_app {
	struct xw_openwrt *backend;
	struct xw_openwrt_config config;
	struct xw_core core;
	struct xw_snapshot proposed;
	bool has_proposed;
	struct uloop_fd listener;
	struct uloop_fd signal_pipe;
	int signal_write;
	int lock_fd;
	struct ubus_object ubus_object;
};

static int xw_signal_write = -1;

static void xw_signal_handler(int signal_number)
{
	unsigned char signal_byte = (unsigned char)signal_number;

	if (xw_signal_write >= 0)
		(void)write(xw_signal_write, &signal_byte, sizeof(signal_byte));
}

static int xw_install_signals(struct xw_app *app)
{
	struct sigaction action = {
		.sa_handler = xw_signal_handler,
	};
	int descriptors[2];

	if (pipe2(descriptors, O_CLOEXEC | O_NONBLOCK))
		return -errno;
	app->signal_pipe.fd = descriptors[0];
	app->signal_write = descriptors[1];
	xw_signal_write = descriptors[1];
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGINT, &action, NULL) ||
	    sigaction(SIGTERM, &action, NULL)) {
		int ret = -errno;

		close(descriptors[0]);
		close(descriptors[1]);
		app->signal_pipe.fd = -1;
		app->signal_write = -1;
		xw_signal_write = -1;
		return ret;
	}
	signal(SIGPIPE, SIG_IGN);
	return 0;
}

static bool xw_safe_runtime_path(const char *path)
{
	const char prefix[] = "/var/run/xpon-wan/";
	size_t length;

	if (!path)
		return false;
	length = strlen(path);
	return !strncmp(path, prefix, sizeof(prefix) - 1) &&
	       !strstr(path, "/../") && !strstr(path, "/./") &&
	       !strstr(path, "//") && length > sizeof(prefix) - 1 &&
	       path[length - 1] != '/';
}

static int xw_fsync_parent(const char *path)
{
	char parent[XW_PATH_LEN];
	char *separator;
	struct stat status;
	int file_descriptor;
	int ret = 0;

	if (!xw_safe_runtime_path(path) || strlen(path) >= sizeof(parent))
		return -EINVAL;
	snprintf(parent, sizeof(parent), "%s", path);
	separator = strrchr(parent, '/');
	if (!separator || separator == parent)
		return -EINVAL;
	*separator = '\0';
	file_descriptor = open(parent,
			       O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (file_descriptor < 0)
		return -errno;
	if (fstat(file_descriptor, &status) || !S_ISDIR(status.st_mode) ||
	    status.st_uid != 0 || (status.st_mode & 07777) != 0700)
		ret = -EPERM;
	else if (fsync(file_descriptor))
		ret = -errno;
	if (close(file_descriptor) && !ret)
		ret = -errno;
	return ret;
}

static int xw_atomic_write(const char *path, const char *data, size_t length)
{
	char temporary[XW_PATH_LEN + 32];
	ssize_t written;
	size_t offset = 0;
	int file_descriptor;
	int ret = 0;

	if (!xw_safe_runtime_path(path))
		return -EINVAL;
	if (snprintf(temporary, sizeof(temporary), "%s.tmp.%ld", path,
		     (long)getpid()) >= (int)sizeof(temporary))
		return -ENAMETOOLONG;
	(void)unlink(temporary);
	file_descriptor = open(temporary,
			       O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
			       O_CLOEXEC,
			       0600);
	if (file_descriptor < 0)
		return -errno;
	while (offset < length) {
		written = write(file_descriptor, data + offset, length - offset);
		if (written < 0) {
			if (errno == EINTR)
				continue;
			ret = -errno;
			goto out;
		}
		if (!written) {
			ret = -EIO;
			goto out;
		}
		offset += (size_t)written;
	}
	if (fsync(file_descriptor)) {
		ret = -errno;
		goto out;
	}
	if (close(file_descriptor)) {
		ret = -errno;
		file_descriptor = -1;
		goto out;
	}
	file_descriptor = -1;
	if (rename(temporary, path))
		ret = -errno;
	else {
		ret = xw_fsync_parent(path);
		if (ret) {
			(void)unlink(path);
			(void)xw_fsync_parent(path);
		}
	}
out:
	if (file_descriptor >= 0 && close(file_descriptor) && !ret)
		ret = -errno;
	if (ret)
		unlink(temporary);
	return ret;
}

static int xw_persist_active(struct xw_app *app)
{
	char packet[XW_MAX_PACKET];
	struct xw_snapshot watermark = {};
	const struct xw_snapshot *snapshot;
	int length;

	if (app->core.has_active) {
		snapshot = &app->core.active;
	} else if (app->core.has_suspended) {
		/* Desired topology is retained, but every runtime handoff is closed. */
		snapshot = &app->core.suspended;
	} else {
		if (!app->core.has_watermark) {
			if (unlink(app->config.snapshot_path) && errno != ENOENT)
				return -errno;
			return xw_fsync_parent(app->config.snapshot_path);
		}
		/*
		 * Keep a non-secret high-water record after FENCE.  This prevents a
		 * delayed packet from an older kernel epoch/generation from reviving
		 * a graph after daemon restart, while carrying no service topology.
		 */
		watermark.event = XW_EVENT_FENCE;
		watermark.generation = app->core.watermark_generation;
		watermark.activation_epoch = app->core.watermark_epoch;
		snapshot = &watermark;
	}
	length = xw_snapshot_format(snapshot, packet,
				    sizeof(packet));
	if (length < 0)
		return length;
	return xw_atomic_write(app->config.snapshot_path, packet,
			       (size_t)length);
}

static void xw_emit_event(struct xw_app *app, const char *name)
{
	struct blob_buf message = {};

	blob_buf_init(&message, 0);
	if (app->core.has_active) {
		blobmsg_add_u64(&message, "generation",
				app->core.active.generation);
		blobmsg_add_u64(&message, "activation_epoch",
				app->core.active.activation_epoch);
		blobmsg_add_u32(&message, "service_count",
				(uint32_t)app->core.active.service_count);
	} else if (app->core.has_suspended) {
		blobmsg_add_u64(&message, "generation",
				app->core.suspended.generation);
		blobmsg_add_u64(&message, "activation_epoch",
				app->core.suspended.activation_epoch);
		blobmsg_add_u32(&message, "service_count",
				(uint32_t)app->core.suspended.service_count);
	} else {
		blobmsg_add_u32(&message, "service_count", 0);
		if (app->core.has_watermark) {
			blobmsg_add_u64(&message, "generation",
					app->core.watermark_generation);
			blobmsg_add_u64(&message, "activation_epoch",
					app->core.watermark_epoch);
		}
	}
	blobmsg_add_u8(&message, "degraded", app->core.degraded);
	ubus_send_event(xw_openwrt_ubus(app->backend), name, message.head);
	blob_buf_free(&message);
}

static int xw_restore_previous(struct xw_app *app,
			       bool had_previous,
			       const struct xw_snapshot *previous)
{
	struct xw_snapshot fence = {
		.event = XW_EVENT_FENCE,
	};
	char error[XW_ERROR_LEN] = "";
	int ret;

	ret = xw_core_fence(&app->core, &fence, error);
	if (ret || !had_previous)
		return ret;
	return xw_core_restore_active(&app->core, previous, error);
}

static int xw_fence_after_persist_failure(struct xw_app *app,
					   char error[XW_ERROR_LEN])
{
	struct xw_snapshot fence = {
		.event = XW_EVENT_FENCE,
	};
	char fence_error[XW_ERROR_LEN] = "";
	int ret;

	ret = xw_core_fence(&app->core, &fence, fence_error);
	if (!ret)
		ret = xw_persist_active(app);
	if (ret) {
		app->core.degraded = true;
		snprintf(error, XW_ERROR_LEN,
			 "runtime persistence failed and terminal FENCE is uncertain");
	}
	return ret;
}

static int xw_process_snapshot(struct xw_app *app,
			       const struct xw_snapshot *snapshot,
			       char error[XW_ERROR_LEN])
{
	struct xw_snapshot previous = app->core.active;
	bool had_previous = app->core.has_active;
	bool had_watermark = app->core.has_watermark;
	uint64_t previous_watermark_generation =
		app->core.watermark_generation;
	uint64_t previous_watermark_epoch = app->core.watermark_epoch;
	int ret;

	switch (snapshot->event) {
	case XW_EVENT_PREPARE:
		{
			bool had_staged = app->core.has_staged;

			ret = xw_core_prepare(&app->core, snapshot, error);
			/*
			 * Keep a policy-rejected proposal visible so an
			 * administrator can learn the canonical service ID, but
			 * never let a competing request overwrite the transaction
			 * that is already staged.
			 */
			if (!had_staged || !ret) {
				app->proposed = *snapshot;
				app->has_proposed = true;
			}
			return ret;
		}
	case XW_EVENT_COMMIT:
		ret = xw_core_commit(&app->core, snapshot, error);
		if (ret)
			return ret;
		ret = xw_persist_active(app);
		if (ret) {
			bool same_epoch = had_previous &&
				previous.activation_epoch ==
				snapshot->activation_epoch;
			int restore_ret;

			/*
			 * Replaying a WAN handoff from an older activation epoch
			 * against the new kernel graph can leak traffic into the
			 * wrong GEM.  Only a same-epoch state may be restored;
			 * otherwise remain fully fenced and let the producer
			 * reconcile the kernel side.
			 */
			restore_ret = xw_restore_previous(
				app, same_epoch, &previous);
			if (restore_ret) {
				app->core.degraded = true;
			} else {
				/* The failed COMMIT was never durable or acknowledged. */
				app->core.has_watermark = had_watermark;
				app->core.watermark_generation =
					previous_watermark_generation;
				app->core.watermark_epoch =
					previous_watermark_epoch;
			}
			if (!restore_ret && xw_persist_active(app)) {
				/*
				 * Never leave an active graph without a durable
				 * runtime teardown record.  If even the restored
				 * state cannot be recorded, fence it and remove
				 * any stale snapshot before returning failure.
				 */
				struct xw_snapshot fence = {
					.event = XW_EVENT_FENCE,
				};
				char fence_error[XW_ERROR_LEN] = "";

				if (xw_core_fence(&app->core, &fence,
						   fence_error) ||
				    xw_persist_active(app))
					app->core.degraded = true;
			}
			snprintf(error, XW_ERROR_LEN,
				 "cannot persist runtime snapshot");
			return ret;
		}
		app->has_proposed = false;
		return 0;
	case XW_EVENT_ABORT:
		ret = xw_core_abort(&app->core, snapshot, error);
		if (!ret)
			app->has_proposed = false;
		return ret;
	case XW_EVENT_FENCE:
		ret = xw_core_fence(&app->core, snapshot, error);
		if (ret)
			return ret;
		app->has_proposed = false;
		ret = xw_persist_active(app);
		if (ret) {
			app->core.degraded = true;
			snprintf(error, XW_ERROR_LEN,
				 "cannot remove runtime snapshot");
			return ret;
		}
		return 0;
	case XW_EVENT_SUSPEND:
		app->has_proposed = false;
		ret = xw_core_suspend(&app->core, snapshot, error);
		if (ret)
			return ret;
		ret = xw_persist_active(app);
		if (ret) {
			(void)xw_fence_after_persist_failure(app, error);
			if (!app->core.degraded)
				snprintf(error, XW_ERROR_LEN,
					 "cannot persist suspended WAN snapshot");
			return ret;
		}
		return 0;
	case XW_EVENT_RECOVER:
		ret = xw_core_resume(&app->core, snapshot, error);
		if (ret)
			return ret;
		ret = xw_persist_active(app);
		if (ret) {
			struct xw_snapshot suspend = {
				.event = XW_EVENT_SUSPEND,
				.generation = snapshot->generation,
				.activation_epoch = snapshot->activation_epoch,
			};
			char suspend_error[XW_ERROR_LEN] = "";

			/* No ACK unless the recovered runtime is durable. */
			if (xw_core_suspend(&app->core, &suspend,
					    suspend_error) || xw_persist_active(app))
				(void)xw_fence_after_persist_failure(app, error);
			if (!app->core.degraded)
				snprintf(error, XW_ERROR_LEN,
					 "cannot persist recovered WAN snapshot");
			return ret;
		}
		return 0;
	default:
		return -EINVAL;
	}
}

static const char *xw_success_event(enum xw_event event)
{
	switch (event) {
	case XW_EVENT_COMMIT:
		return "xpon.wan.committed";
	case XW_EVENT_FENCE:
		return "xpon.wan.fenced";
	case XW_EVENT_SUSPEND:
		return "xpon.wan.suspended";
	case XW_EVENT_RECOVER:
		return "xpon.wan.recovered";
	default:
		return NULL;
	}
}

static void xw_send_response(int client, int ret,
			     const struct xw_snapshot *snapshot,
			     const char *error)
{
	char response[256];
	int length;

	if (!ret)
		length = snprintf(response, sizeof(response),
				  "OK %s %" PRIu64 " %" PRIu64 " %zu\n",
				  xw_event_name(snapshot->event),
				  snapshot->generation,
				  snapshot->activation_epoch,
				  snapshot->service_count);
	else
		length = snprintf(response, sizeof(response), "ERR %d %s\n",
				  -ret, error && error[0] ? error :
				  "operation failed");
	if (length > 0)
		(void)send(client, response, (size_t)length, MSG_NOSIGNAL);
}

static void xw_listener_callback(struct uloop_fd *file, unsigned int events)
{
	struct xw_app *app = container_of(file, struct xw_app, listener);
	char packet[XW_MAX_PACKET + 1];
	char error[XW_ERROR_LEN] = "";
	struct xw_snapshot snapshot;
	struct ucred credentials;
	socklen_t credentials_length = sizeof(credentials);
	ssize_t length;
	int client;
	int ret;

	(void)events;
	for (;;) {
		struct timeval receive_timeout = {
			.tv_sec = 1,
		};
		struct timeval send_timeout = {
			.tv_sec = 0,
			.tv_usec = 500000,
		};
		const char *success_event = NULL;

		credentials_length = sizeof(credentials);
		client = accept4(file->fd, NULL, NULL, SOCK_CLOEXEC);
		if (client < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				return;
			return;
		}
		if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &credentials,
			       &credentials_length) || credentials.uid != 0) {
			close(client);
			continue;
		}
		(void)setsockopt(client, SOL_SOCKET, SO_RCVTIMEO,
				 &receive_timeout, sizeof(receive_timeout));
		(void)setsockopt(client, SOL_SOCKET, SO_SNDTIMEO,
				 &send_timeout, sizeof(send_timeout));
		memset(&snapshot, 0, sizeof(snapshot));
		length = recv(client, packet, XW_MAX_PACKET, MSG_TRUNC);
		if (length <= 0) {
			close(client);
			continue;
		}
		ret = xw_snapshot_parse(packet, (size_t)length, &snapshot,
					error);
		if (!ret) {
			size_t index;

			syslog(LOG_INFO,
				"transaction-begin: event=%s generation=%" PRIu64 " epoch=%" PRIu64 " services=%zu",
				xw_event_name(snapshot.event), snapshot.generation,
				snapshot.activation_epoch, snapshot.service_count);
			for (index = 0; index < snapshot.service_count; index++) {
				const struct xw_service *service = &snapshot.service[index];

				syslog(LOG_INFO,
					"service-plan: id=%08x device=%s owner=%s port=%u",
					service->service_id, service->device,
					xw_owner_name(service->owner), service->port);
			}
		} else {
			/* Parser diagnostics are constants; never echo the untrusted packet. */
			syslog(LOG_WARNING,
				"transaction-rejected: stage=parse error=%d", ret);
		}
		if (!ret)
			ret = xw_openwrt_begin_request(app->backend,
						       snapshot.event, error);
		if (!ret) {
			ret = xw_process_snapshot(app, &snapshot, error);
			xw_openwrt_end_request(app->backend);
		}
		if (!ret)
			success_event = xw_success_event(snapshot.event);
		if (!ret)
			syslog(LOG_INFO,
				"transaction-complete: event=%s generation=%" PRIu64 " epoch=%" PRIu64 " services=%zu state=%s",
				xw_event_name(snapshot.event), snapshot.generation,
				snapshot.activation_epoch, snapshot.service_count,
				app->core.degraded ? "degraded" :
				app->core.has_active ? "active" :
				app->core.has_suspended ? "suspended" : "fenced");
		else if (snapshot.event >= XW_EVENT_PREPARE &&
			 snapshot.event <= XW_EVENT_RECOVER)
			syslog(LOG_WARNING,
				"transaction-failed: event=%s generation=%" PRIu64 " epoch=%" PRIu64 " error=%d detail=%s",
				xw_event_name(snapshot.event), snapshot.generation,
				snapshot.activation_epoch, ret,
				error[0] ? error : "operation failed");
		xw_send_response(client, ret, &snapshot, error);
		close(client);
		/* ubus_send_event() uses libubus' timeout-less completion path.  Publish
		 * observability only after the transaction reply is owned by the producer;
		 * a slow event listener must never turn a durable COMMIT into an apparent
		 * client timeout followed by a kernel-side rollback. */
		if (success_event)
			xw_emit_event(app, success_event);
	}
}

static void xw_signal_callback(struct uloop_fd *file, unsigned int events)
{
	unsigned char buffer[32];

	(void)events;
	while (read(file->fd, buffer, sizeof(buffer)) > 0)
		;
	uloop_end();
}

static int xw_bind_listener(struct xw_app *app)
{
	struct sockaddr_un address = {
		.sun_family = AF_UNIX,
	};
	struct stat existing;
	int file_descriptor;
	int ret;

	if (!xw_safe_runtime_path(app->config.socket_path) ||
	    strlen(app->config.socket_path) >= sizeof(address.sun_path))
		return -EINVAL;
	ret = xw_fsync_parent(app->config.socket_path);
	if (ret)
		return ret;
	snprintf(address.sun_path, sizeof(address.sun_path), "%s",
		 app->config.socket_path);
	if (!lstat(address.sun_path, &existing)) {
		if (!S_ISSOCK(existing.st_mode))
			return -EEXIST;
		if (unlink(address.sun_path))
			return -errno;
	} else if (errno != ENOENT) {
		return -errno;
	}
	file_descriptor = socket(AF_UNIX,
				 SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK,
				 0);
	if (file_descriptor < 0)
		return -errno;
	if (bind(file_descriptor, (struct sockaddr *)&address,
		 sizeof(address)) ||
	    chmod(address.sun_path, 0600) ||
	    listen(file_descriptor, 8)) {
		ret = -errno;

		close(file_descriptor);
		unlink(address.sun_path);
		return ret;
	}
	app->listener.fd = file_descriptor;
	return 0;
}

static int xw_acquire_lock(struct xw_app *app)
{
	const char path[] = "/var/run/xpon-wan/daemon.lock";
	struct stat status;
	int file_descriptor;
	int ret;

	ret = xw_fsync_parent(path);
	if (ret)
		return ret;
	file_descriptor = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC,
			       0600);
	if (file_descriptor < 0)
		return -errno;
	if (fstat(file_descriptor, &status) || !S_ISREG(status.st_mode) ||
	    status.st_uid != 0 || (status.st_mode & 07777) != 0600) {
		close(file_descriptor);
		return -EPERM;
	}
	if (flock(file_descriptor, LOCK_EX | LOCK_NB)) {
		ret = errno == EWOULDBLOCK ? -EALREADY : -errno;
		close(file_descriptor);
		return ret;
	}
	app->lock_fd = file_descriptor;
	return 0;
}

static int xw_fence_stale_snapshot(struct xw_app *app,
				    bool cleanup_verified)
{
	struct xw_snapshot snapshot;
	char packet[XW_MAX_PACKET + 1];
	char error[XW_ERROR_LEN] = "";
	size_t length = 0;
	int file_descriptor;
	int ret;
	struct stat status;

	if (!xw_safe_runtime_path(app->config.snapshot_path))
		return -EINVAL;
	file_descriptor = open(app->config.snapshot_path,
			       O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (file_descriptor < 0)
		return errno == ENOENT ? 0 : -errno;
	if (fstat(file_descriptor, &status) || !S_ISREG(status.st_mode) ||
	    status.st_uid != 0 || (status.st_mode & 07777) != 0600) {
		close(file_descriptor);
		return -EPERM;
	}
	for (;;) {
		ssize_t received = read(file_descriptor, packet + length,
					sizeof(packet) - length);

		if (received < 0) {
			if (errno == EINTR)
				continue;
			ret = -errno;
			close(file_descriptor);
			return ret;
		}
		if (!received)
			break;
		length += (size_t)received;
		if (length == sizeof(packet))
			break;
	}
	close(file_descriptor);
	if (!length || length > XW_MAX_PACKET) {
		int remove_ret = unlink(app->config.snapshot_path) ? -errno :
			xw_fsync_parent(app->config.snapshot_path);

		return remove_ret ? remove_ret : -EINVAL;
	}
	ret = xw_snapshot_parse(packet, length, &snapshot, error);
	if (ret || (snapshot.event != XW_EVENT_COMMIT &&
		    snapshot.event != XW_EVENT_RECOVER &&
		    snapshot.event != XW_EVENT_FENCE)) {
		int remove_ret;

		/*
		 * Never retry a malformed runtime file forever.  It contains
		 * no credentials and /var/run is volatile; remove it and
		 * require an explicit producer FENCE before a new PREPARE.
		 */
		remove_ret = unlink(app->config.snapshot_path) ? -errno :
			xw_fsync_parent(app->config.snapshot_path);
		if (remove_ret)
			return remove_ret;
		return ret ? ret : -EINVAL;
	}
	ret = xw_core_seed_watermark(&app->core, snapshot.generation,
				     snapshot.activation_epoch, error);
	if (ret)
		return ret;
	if (snapshot.event == XW_EVENT_FENCE)
		return 0;

	/*
	 * Startup cleanup has closed every owned runtime object.  Keep the exact
	 * non-secret desired topology as RECOVER-only state; xpond may recreate it
	 * only after independently checking O5, kernel epoch and generation.  An
	 * old COMMIT file is migrated to the same safe representation.
	 */
	if (cleanup_verified)
		ret = xw_core_seed_suspended(&app->core, &snapshot, error);
	else
		ret = -EIO;
	if (!ret)
		return xw_persist_active(app);

	/* Policy drift or uncertain cleanup makes the saved graph terminal. */
	if (xw_core_fence(&app->core, &(struct xw_snapshot) {
		.event = XW_EVENT_FENCE,
		.generation = snapshot.generation,
		.activation_epoch = snapshot.activation_epoch,
	}, error))
		return ret;
	if (xw_persist_active(app))
		return ret;
	return ret;
}

static int xw_ubus_status(struct ubus_context *context,
			  struct ubus_object *object,
			  struct ubus_request_data *request,
			  const char *method, struct blob_attr *message)
{
	struct xw_app *app = container_of(object, struct xw_app, ubus_object);
	struct blob_buf reply = {};
	void *array;
	size_t index;
	const struct xw_snapshot *desired = app->core.has_active ?
		&app->core.active : app->core.has_suspended ?
		&app->core.suspended : NULL;
	bool all_carrier = app->core.has_active &&
		app->core.active.service_count > 0;
	bool runtime_valid = app->core.has_active && !app->core.degraded;

	(void)method;
	(void)message;
	blob_buf_init(&reply, 0);
	blobmsg_add_string(&reply, "state",
			   app->core.degraded ? "degraded" :
			   app->core.has_active ? "active" :
			   app->core.has_suspended ? "suspended" : "fenced");
	blobmsg_add_u8(&reply, "staged", app->core.has_staged);
	blobmsg_add_u8(&reply, "reconcile_required", app->core.degraded);
	if (app->core.has_watermark) {
		blobmsg_add_u64(&reply, "watermark_generation",
				app->core.watermark_generation);
		blobmsg_add_u64(&reply, "watermark_activation_epoch",
				app->core.watermark_epoch);
	}
	if (app->core.has_staged) {
		blobmsg_add_u64(&reply, "staged_generation",
				app->core.staged.generation);
		blobmsg_add_u64(&reply, "staged_activation_epoch",
				app->core.staged.activation_epoch);
	}
	if (app->core.has_active) {
		blobmsg_add_u64(&reply, "generation",
				app->core.active.generation);
		blobmsg_add_u64(&reply, "activation_epoch",
				app->core.active.activation_epoch);
	} else if (app->core.has_suspended) {
		blobmsg_add_u64(&reply, "generation",
				app->core.suspended.generation);
		blobmsg_add_u64(&reply, "activation_epoch",
				app->core.suspended.activation_epoch);
	}
	array = blobmsg_open_array(&reply, "services");
	for (index = 0; desired && index < desired->service_count; index++) {
		const struct xw_service *service =
			&desired->service[index];
		struct xw_openwrt_service_status runtime = {};
		void *table = blobmsg_open_table(&reply, NULL);
		char identifier[9];
		int status_ret;

		snprintf(identifier, sizeof(identifier), "%08x",
			 service->service_id);
		blobmsg_add_string(&reply, "id", identifier);
		blobmsg_add_string(&reply, "device", service->device);
		blobmsg_add_string(&reply, "owner",
				   xw_owner_name(service->owner));
		blobmsg_add_u32(&reply, "port", service->port);
		blobmsg_add_string(&reply, "mode",
				   xw_openwrt_service_mode(app->backend,
							    service));
		status_ret = app->core.has_active ?
			xw_openwrt_service_status(app->backend, service,
						   &runtime) : 0;
		blobmsg_add_u8(&reply, "runtime_valid",
			       !app->core.degraded && !status_ret &&
			       runtime.applied && runtime.carrier);
		if (app->core.has_active && !status_ret) {
			blobmsg_add_u8(&reply, "applied", runtime.applied);
			blobmsg_add_u8(&reply, "netdev_present",
				       runtime.netdev_present);
			blobmsg_add_u8(&reply, "admin_up", runtime.admin_up);
			blobmsg_add_u8(&reply, "carrier", runtime.carrier);
			blobmsg_add_u8(&reply, "bridge_attached",
				       runtime.bridge_attached);
			blobmsg_add_u8(&reply, "netifd_main",
				       runtime.main_dynamic);
			blobmsg_add_u8(&reply, "netifd_main_armed",
				       runtime.main_armed);
			blobmsg_add_u8(&reply, "netifd_main_available",
				       runtime.main_available);
			blobmsg_add_u8(&reply, "netifd_ipv6",
				       runtime.ipv6_dynamic);
			blobmsg_add_u8(&reply, "netifd_ipv6_armed",
				       runtime.ipv6_armed);
			blobmsg_add_u8(&reply, "netifd_ipv6_up",
				       runtime.ipv6_up);
			blobmsg_add_u8(&reply, "netifd_ipv6_pending",
				       runtime.ipv6_pending);
			blobmsg_add_u8(&reply, "netifd_ipv6_available",
				       runtime.ipv6_available);
			blobmsg_add_u8(&reply, "netifd_up",
				       runtime.netifd_up);
			blobmsg_add_u8(&reply, "netifd_pending",
				       runtime.netifd_pending);
			if (!runtime.applied || !runtime.carrier)
				runtime_valid = false;
			if (!runtime.carrier)
				all_carrier = false;
		} else if (app->core.has_active) {
			runtime_valid = false;
			all_carrier = false;
		} else {
			blobmsg_add_u8(&reply, "applied", false);
			blobmsg_add_u8(&reply, "netdev_present", false);
			blobmsg_add_u8(&reply, "admin_up", false);
			blobmsg_add_u8(&reply, "carrier", false);
		}
		blobmsg_close_table(&reply, table);
	}
	blobmsg_close_array(&reply, array);
	blobmsg_add_u8(&reply, "runtime_valid", runtime_valid);
	blobmsg_add_u8(&reply, "carrier", all_carrier);
	if (app->has_proposed) {
		void *proposed;

		blobmsg_add_u64(&reply, "proposed_generation",
				app->proposed.generation);
		blobmsg_add_u64(&reply, "proposed_activation_epoch",
				app->proposed.activation_epoch);
		proposed = blobmsg_open_array(&reply, "proposed_services");
		for (index = 0; index < app->proposed.service_count; index++) {
			const struct xw_service *service =
				&app->proposed.service[index];
			void *table = blobmsg_open_table(&reply, NULL);
			char identifier[9];

			snprintf(identifier, sizeof(identifier), "%08x",
				 service->service_id);
			blobmsg_add_string(&reply, "id", identifier);
			blobmsg_add_string(&reply, "device",
					   service->device);
			blobmsg_add_string(&reply, "owner",
					   xw_owner_name(service->owner));
			blobmsg_add_u32(&reply, "port", service->port);
			blobmsg_add_string(&reply, "mode",
					   xw_openwrt_service_mode(
						   app->backend, service));
			blobmsg_close_table(&reply, table);
		}
		blobmsg_close_array(&reply, proposed);
	}
	ubus_send_reply(context, request, reply.head);
	blob_buf_free(&reply);
	return 0;
}

static const struct ubus_method xw_ubus_methods[] = {
	UBUS_METHOD_NOARG("status", xw_ubus_status),
};

static struct ubus_object_type xw_ubus_type =
	UBUS_OBJECT_TYPE("xpon.wan", xw_ubus_methods);

static int xw_register_ubus(struct xw_app *app)
{
	app->ubus_object.name = "xpon.wan";
	app->ubus_object.type = &xw_ubus_type;
	app->ubus_object.methods = xw_ubus_methods;
	app->ubus_object.n_methods = ARRAY_SIZE(xw_ubus_methods);
	return ubus_add_object(xw_openwrt_ubus(app->backend),
			       &app->ubus_object);
}

static void xw_shutdown(struct xw_app *app)
{
	struct xw_snapshot fence = {
		.event = XW_EVENT_FENCE,
	};
	char error[XW_ERROR_LEN] = "";
	int ret = 0;

	/*
	 * Only the instance holding daemon.lock owns runtime resources.  A second
	 * instance which failed LOCK_NB must exit without fencing the live owner's
	 * interfaces or snapshot.
	 */
	if (app->lock_fd >= 0) {
		ret = xw_core_fence(&app->core, &fence, error);
		if (!ret)
			ret = xw_persist_active(app);
		if (ret)
			syslog(LOG_ERR,
				"shutdown: terminal fence is not durable error=%d",
				ret);
	}
	if (app->listener.fd >= 0) {
		uloop_fd_delete(&app->listener);
		close(app->listener.fd);
		app->listener.fd = -1;
		unlink(app->config.socket_path);
	}
	if (app->signal_pipe.fd >= 0) {
		uloop_fd_delete(&app->signal_pipe);
		close(app->signal_pipe.fd);
		app->signal_pipe.fd = -1;
	}
	if (app->signal_write >= 0) {
		close(app->signal_write);
		app->signal_write = -1;
	}
	if (app->lock_fd >= 0) {
		(void)flock(app->lock_fd, LOCK_UN);
		close(app->lock_fd);
		app->lock_fd = -1;
	}
	xw_signal_write = -1;
}

int main(void)
{
	struct xw_app app = {
		.listener.fd = -1,
		.signal_pipe.fd = -1,
		.signal_write = -1,
		.lock_fd = -1,
	};
	char error[XW_ERROR_LEN] = "";
	bool startup_degraded = false;
	int ret;

	openlog("xpon-wan", LOG_PID, LOG_DAEMON);
	ret = uloop_init();
	if (ret)
		goto out_log;
	ret = xw_openwrt_create(&app.backend, &app.config, error);
	if (ret) {
		fprintf(stderr, "xpon-wan: %s\n", error);
		syslog(LOG_ERR, "startup: backend initialization failed: %s",
			error[0] ? error : "unknown error");
		goto out_uloop;
	}
	if (!app.config.enabled) {
		syslog(LOG_INFO, "startup: disabled by local policy");
		ret = 0;
		goto out_backend;
	}
	if (!xw_safe_runtime_path(app.config.socket_path) ||
	    !xw_safe_runtime_path(app.config.snapshot_path) ||
	    !strcmp(app.config.socket_path, app.config.snapshot_path) ||
	    !strcmp(app.config.socket_path,
		    "/var/run/xpon-wan/daemon.lock") ||
	    !strcmp(app.config.snapshot_path,
		    "/var/run/xpon-wan/daemon.lock")) {
		fprintf(stderr, "xpon-wan: invalid or colliding runtime paths\n");
		ret = -EINVAL;
		goto out_backend;
	}
	xw_core_init(&app.core, xw_openwrt_ops(), app.backend);
	ubus_add_uloop(xw_openwrt_ubus(app.backend));
	ret = xw_install_signals(&app);
	if (ret)
		goto out_backend;
	app.signal_pipe.cb = xw_signal_callback;
	uloop_fd_add(&app.signal_pipe, ULOOP_READ);
	ret = xw_acquire_lock(&app);
	if (ret)
		goto out_shutdown;
	/* Do not expose the control plane while crash residue is being fenced. */
	ret = xw_openwrt_cleanup_owned(app.backend, error);
	if (ret) {
		fprintf(stderr, "xpon-wan: startup cleanup failed: %s\n",
			error[0] ? error : "unknown error");
		syslog(LOG_ERR, "startup: owned-runtime cleanup failed: %s",
			error[0] ? error : "unknown error");
		startup_degraded = true;
	}
	error[0] = '\0';
	ret = xw_fence_stale_snapshot(&app, !startup_degraded);
	if (ret) {
		fprintf(stderr, "xpon-wan: stale snapshot fence failed: %s\n",
			error[0] ? error : "unknown error");
		syslog(LOG_ERR, "startup: stale-snapshot fence failed: %s",
			error[0] ? error : "unknown error");
		startup_degraded = true;
	}
	if (startup_degraded)
		app.core.degraded = true;
	ret = xw_bind_listener(&app);
	if (ret)
		goto out_shutdown;
	app.listener.cb = xw_listener_callback;
	uloop_fd_add(&app.listener, ULOOP_READ);
	ret = xw_register_ubus(&app);
	if (ret)
		goto out_shutdown;
	syslog(LOG_INFO,
		"startup: ready socket=%s state=%s",
		app.config.socket_path,
		app.core.degraded ? "degraded" :
		app.core.has_suspended ? "suspended" : "fenced");
	uloop_run();
	ret = 0;
out_shutdown:
	xw_shutdown(&app);
out_backend:
	xw_openwrt_destroy(app.backend);
out_uloop:
	uloop_done();
out_log:
	closelog();
	return ret ? EXIT_FAILURE : EXIT_SUCCESS;
}
