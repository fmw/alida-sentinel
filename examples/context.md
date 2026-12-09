# Deployment context

- `example/web` is the public website. It is reachable from the internet behind a
  load balancer and renders templates shipped inside the image only; users cannot
  upload templates.
- Outbound HTTP from the web image goes to a fixed list of internal services.
- Nothing in this deployment processes untrusted archives or images.
- A weekend outage of the website is acceptable; a data leak is not.
