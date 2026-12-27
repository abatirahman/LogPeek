export const MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024; // 50 MB

export const DETECTION_CONFIG = {
  bruteForce: {
    mitre: 'T1110',
    windowMs: 5 * 60 * 1000,
    postThreshold: 10,
    authStatusThreshold: 10,
    loginPaths: ['/login', '/wp-login.php', '/admin/login', '/api/auth'] as const,
    authStatuses: [401, 403] as const,
  },
  sensitivePath: {
    mitre: 'T1595',
    envSegment: '.env',
    gitSegment: '.git',
    wpLoginPath: '/wp-login.php',
    phpMyAdminPath: '/phpmyadmin',
    traversalTokens: ['../', '..\\'] as const,
  },
  scanner: {
    mitre: 'T1595',
    userAgentTokens: ['sqlmap', 'nikto', 'nuclei', 'nmap', 'masscan'] as const,
    notFoundWindowMs: 60 * 1000,
    notFoundThreshold: 30,
  },
} as const;
