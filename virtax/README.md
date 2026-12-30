# The change to virtax

A standby answers as its original does until a program is given something random. From then on the two differ, and before this change the only cure was a whole new copy. With it, virtax makes a running standby the same as its machine again: it is given the memory and the disk blocks that either has written since they were last the same, and goes on from there. That takes some 0.3 seconds, of which the machine is held still for about 15 milliseconds.

It is a patch to two of virtax 0.1.25's programs:

- **the monitor** (`virtax-vmm`, one for each machine) has a new service, `virtax.vmm.Twins`. `Mark` starts to note what a machine writes. `Halt` holds the copy still and says what it wrote. `Capture` holds the machine still for a moment and gives what either has written, with the state of its processors and devices. `Renew` lays that into the copy and has it go on. `GoOn` has a copy that is held still go on without that, for when its machine has died meanwhile.
- **the storage server** has another, `virtax.storage.Twins`, which notes the blocks written to a volume, reads them as they were at an instant, and lays others in their place.

Nothing else of virtax changes, neither its worker, its control, its kernel module nor its files, and nothing that virtax does today goes another way. Samewire asks for the new services when it needs them. Where they are not there it says so in its log and makes a new copy, so a cluster can have the change on some workers and not on others.

## Put it in

On a machine that can build virtax (its own `./setup` installs what that needs), and then on each worker, as root:

```sh
virtax/build.sh                      # leaves the two programs in virtax/built
sudo virtax/install.sh virtax/built
sudo virtax/install.sh --undo        # and virtax is as it was
```

The installer refuses another version than 0.1.25, keeps the program it replaces, and puts it back when virtax does not start. Machines that run go on: one can have its standby updated in place once it was stopped and started, or has taken over.

Between two workers Samewire then uses TCP port 14790 beside UDP port 14790. That connection is encrypted, and each side has to have the key that the network's labels name.

## How it was checked

A machine was made to write to its memory and disk without end, its copy was updated eight times, and then both were compared byte for byte: 327,436 pages of memory and disk, none different ([test/twins](../test/twins)). The kills are in [the results](../results/README.md).

## Licence

The two programs are part of virtax's core, so [the patch](twins.patch) is under the licence of what it changes: [PolyForm Noncommercial 1.0.0](../LICENSES/PolyForm-Noncommercial-1.0.0.md) with [virtax's exception for small companies](../LICENSES/LicenseRef-Virtax-Small-Company-Exception.md).

Required Notice: Copyright (c) 2026 Azin Tech Operating Company B.V.

The scripts beside it are Apache-2.0, as the rest of Samewire is.
