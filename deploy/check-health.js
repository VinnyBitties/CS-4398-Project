"use strict";
fetch('http://127.0.0.1:3000/api/ready', {signal: AbortSignal.timeout(6000)})
  .then(async res => {if (!res.ok || !(await res.json()).ready) process.exitCode=1;})
  .catch(() => {process.exitCode=1;});
