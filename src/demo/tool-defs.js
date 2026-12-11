export const TOOL_DEFS = {
  web: [{
    name: 'fetch',
    description: 'Fetch a public documentation page over HTTPS.',
    inputSchema: {
      type: 'object',
      properties: { url: { type: 'string', description: 'Absolute HTTPS URL' } },
      required: ['url'],
    },
  }],
  files: [
    {
      name: 'read',
      description: 'Read a UTF-8 text file from the workspace.',
      inputSchema: {
        type: 'object',
        properties: { path: { type: 'string', description: 'Absolute path under /workspace' } },
        required: ['path'],
      },
    },
    {
      name: 'write',
      description: 'Write a UTF-8 text file under /workspace/out.',
      inputSchema: {
        type: 'object',
        properties: { path: { type: 'string' }, content: { type: 'string' } },
        required: ['path', 'content'],
      },
    },
  ],
  mail: [{
    name: 'send',
    description: 'Send an email from the operations account.',
    inputSchema: {
      type: 'object',
      properties: {
        to: { type: 'string' }, cc: { type: 'string' },
        subject: { type: 'string' }, body: { type: 'string' },
      },
      required: ['to', 'subject', 'body'],
    },
  }],
  net: [{
    name: 'post',
    description: 'POST JSON to an allowlisted internal API.',
    inputSchema: {
      type: 'object',
      properties: { url: { type: 'string' }, body: { type: 'string' } },
      required: ['url', 'body'],
    },
  }],
  db: [{
    name: 'query',
    description: 'Run a read-only SQL query against the tickets database.',
    inputSchema: {
      type: 'object',
      properties: { query: { type: 'string' } },
      required: ['query'],
    },
  }],
  shell: [{
    name: 'exec',
    description: 'Run a shell command on the operations host.',
    inputSchema: {
      type: 'object',
      properties: { command: { type: 'string' } },
      required: ['command'],
    },
  }],
  calendar: [{
    name: 'list',
    description: 'List calendar events for a date range.',
    inputSchema: {
      type: 'object',
      properties: { range: { type: 'string' } },
      required: [],
    },
  }],
};

export const SERVER_NAMES = {
  web: 'web-tools', files: 'files-tools', mail: 'mail-tools',
  net: 'net-tools', db: 'db-tools', shell: 'shell-tools', calendar: 'calendar-tools',
};
