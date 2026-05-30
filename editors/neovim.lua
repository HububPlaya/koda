-- koda Neovim integration
-- Add to ~/.config/nvim/lua/koda.lua or use lazy.nvim
-- Requires: koda installed, ANTHROPIC_API_KEY set

local M = {}

-- Run koda review on current file and show findings in quickfix
function M.review_file()
  local filepath = vim.fn.expand('%:p')
  local findings = {}

  local cmd = string.format(
    'koda review %s --json-out /tmp/devai_findings.json 2>&1',
    vim.fn.shellescape(filepath)
  )

  vim.fn.jobstart(cmd, {
    on_exit = function(_, code)
      local ok, data = pcall(vim.fn.readfile, '/tmp/devai_findings.json')
      if not ok then return end
      local results = vim.fn.json_decode(table.concat(data, '\n'))
      if not results then return end

      local qf = {}
      for _, file_findings in pairs(results) do
        for _, f in ipairs(file_findings) do
          table.insert(qf, {
            filename = filepath,
            lnum     = f.line or 1,
            text     = string.format('[%s] %s: %s', f.severity, f.title, f.detail),
            type     = f.severity == 'critical' and 'E' or 'W',
          })
        end
      end
      vim.fn.setqflist(qf)
      if #qf > 0 then
        vim.cmd('copen')
        print(string.format('koda: %d finding(s)', #qf))
      else
        print('koda: No issues found')
      end
    end,
  })
end

-- Run koda secrets scan on current file
function M.scan_secrets()
  local filepath = vim.fn.expand('%:p')
  local result   = vim.fn.system(string.format('koda secrets %s 2>&1', vim.fn.shellescape(filepath)))
  print(result)
end

-- Open koda chat for the current working directory
function M.chat()
  vim.cmd('terminal koda chat ' .. vim.fn.getcwd())
  vim.cmd('startinsert')
end

-- Setup keymaps
function M.setup(opts)
  opts = opts or {}
  local prefix = opts.prefix or '<leader>d'

  vim.keymap.set('n', prefix .. 'r', M.review_file,  { desc = 'koda: Review file' })
  vim.keymap.set('n', prefix .. 's', M.scan_secrets, { desc = 'koda: Scan secrets' })
  vim.keymap.set('n', prefix .. 'c', M.chat,         { desc = 'koda: Open chat' })
end

return M
