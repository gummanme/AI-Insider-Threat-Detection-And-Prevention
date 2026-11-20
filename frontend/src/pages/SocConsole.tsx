import React from 'react';

/**
 * SOC Console: alerts, prevention, login approval and the identity & access (IAM) directory.
 * It is the standalone console served by the backend at /soc, shown inside this layout so the
 * sidebar stays in place. It has its own SOC sign-in (analyst / lead / admin).
 */
const SocConsole: React.FC = () => (
  <iframe
    id="soc-console-frame"
    title="SOC Console"
    src="/soc?embedded=1"
    style={{
      width: '100%',
      height: 'calc(100vh - 130px)',
      minHeight: 560,
      border: 0,
      borderRadius: 12,
      background: '#0e1419',
    }}
  />
);

export default SocConsole;
