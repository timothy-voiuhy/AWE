# Docker storage on this machine

Docker Engine is shared by the local projects. Its images, container filesystems,
named volumes, logs, and build cache live on the secondary WDC drive's ext4
partition, UUID `eeb2f806-7169-43d2-858c-1a094d71af33`.

The partition mounts at `/mnt/awe-storage`. Dedicated directories are bind mounted
to preserve Docker's existing paths and the paths recorded in existing containers:

| Data | Directory on the secondary drive | Host path |
| --- | --- | --- |
| Docker Engine | `/mnt/awe-storage/awe-docker/docker` | `/var/lib/docker` |
| containerd | `/mnt/awe-storage/awe-docker/containerd` | `/var/lib/containerd` |
| Legacy AWE MongoDB | `/mnt/awe-storage/awe-docker/awe-mongodb-data` | `/home/program/.awe/mongodb/data` |

`/etc/fstab` makes these mounts persistent. The `awe-storage.conf` drop-ins under
`/etc/systemd/system/docker.service.d/` and
`/etc/systemd/system/containerd.service.d/` require the mounts before starting
either service. If the secondary drive is unavailable, these services cannot
start and write to the main drive's underlying directories.

Verify the physical storage with:

```bash
findmnt -T /var/lib/docker
findmnt -T /var/lib/containerd
findmnt -T /home/program/.awe/mongodb/data
df -h / /var/lib/docker /var/lib/containerd
docker ps
```

`docker info` still reports `/var/lib/docker`; the bind mount routes that path to
the secondary drive. Moving the checkout alone does not move Docker's storage.
The host mount configuration applies to this machine and is separate from Compose.

The local `.env` also sets `AWE_DOCKER_WORKSPACE_DIR` to
`/media/program/01DA55CA5F28E000/Documents/AWE/.awe-projects`. This matches
Compose's `./.awe-projects:/data/projects` bind mount, so tool containers launched
through the host Docker socket access the same workspace on the secondary drive.
Update that setting if the checkout moves.

The migration's original configuration files, container/image/volume inventories,
and checksum verification records are saved under
`/root/awe-docker-migration-20261116/` (administrator access required).
Original data copies on the main drive were removed after verification and
successful container checks.

The daemon's `data-root` and storage driver remain unchanged. See the official
[Docker data directory documentation](https://docs.docker.com/engine/daemon/#daemon-data-directory)
for how Engine stores its data.
