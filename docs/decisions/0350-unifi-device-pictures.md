# 0350: The edge gets device pictures from the UniFi console

Issue: #2841. Related: #729 (what requests for icons tell), #1388 and #1404 (cached pictures in the console).

## Context

The UniFi console shows a picture of each UniFi device. Picket could show them too, but only after somebody ran a
script by hand that was in neither the package nor the container image. The script fetched them from Ubiquiti. So
no normal installation had pictures.

## Decision

**Nothing outside the network is asked for a picture**: not by Core, not by the edge, not by the browser.

**The edge asks the UniFi console.** It already reads the console and holds its API key, which Core never sends
anywhere else, and Core may have no route to the console. It reads the console's list of models
(`v2/api/site/<site>/models`) and then the 64-pixel file that the console's own page shows, a size that is there
with and without `picket-unifi-guard`. It makes each file name itself, from ids that it has checked, and follows no
redirect. This runs beside the reads, on a connection of its own, one picture at a time.

**Core says what it wants.** The answer to a stored complete read names up to 20 pictures, and the edge sends those to
`POST /v1/unifi/pictures`. Core takes only pictures it asked that edge for, each once, and only a PNG of up to
129 pixels per side and 96 KiB. So a faulty edge can't fill the store.

**The cache.** Core asks at once for a model it doesn't know. It asks daily whether a known picture changed, with the
`ETag`, at a time that differs by picture. When the console has none, Core asks again only after the Network version
has changed. Images are stored by content and shared, but what a console says of its pictures counts for that console
alone. An answer that is no picture, as from a console that is starting, changes nothing. After a change of the
controller, the pictures stay until the new console has answered. The store is limited to 2,000 images and 32 MiB, and
what nothing names any more is deleted.

**A picture is decoration.** Without one the console shows a drawing. No failure raises an alert or delays a read. The
pictures are Ubiquiti's: they are in no package, test, demo or document of Picket, and backups leave them out.

**Clients keep Picket's drawings.** UniFi takes only addresses at Ubiquiti for a client's icon, so the console holds no
picture of one. Picket asks nobody outside, so there is nothing for it to fetch.

## Rejected

- **Core fetches from Ubiquiti's public catalogue.** It works, but every installation would ask a server on the Internet.
- **Core asks the console.** It would need the API key and a route to every console.
- **The console's own catalogue file on disk.** It needs access to files of the console, and names pictures that the
  console doesn't have.
- **The import script.** Nobody finds it, and it asks Ubiquiti.
