import plugin from '@typescript-eslint/eslint-plugin';
import parser from '@typescript-eslint/parser';

export default [
    { ignores: ['main.js'] },
    {
        files: ['src/**/*.ts'],
        languageOptions: { parser },
        plugins: { '@typescript-eslint': plugin },
        rules: {
            ...plugin.configs.recommended.rules,
            '@typescript-eslint/no-unused-vars': 'warn',
            '@typescript-eslint/no-explicit-any': 'warn',
        },
    },
];
