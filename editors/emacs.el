;;; koda.el --- Emacs integration for koda code review
;; Add to ~/.emacs.d/init.el: (load "path/to/koda.el")
;;
;; Keybindings (customize by changing C-c d prefix):
;;   C-c d r  — Review current file
;;   C-c d s  — Scan for secrets
;;   C-c d c  — Open koda chat

(defgroup koda nil
  "koda AI code review integration."
  :group 'tools)

(defcustom koda-executable "koda"
  "Path to the koda executable."
  :type 'string :group 'koda)

(defun koda-review-file ()
  "Run koda review on the current file and show findings."
  (interactive)
  (let* ((filepath (buffer-file-name))
         (output-file (make-temp-file "koda-findings" nil ".json"))
         (cmd (format "%s review %s --json-out %s"
                      koda-executable
                      (shell-quote-argument filepath)
                      (shell-quote-argument output-file))))
    (message "koda: reviewing %s..." (file-name-nondirectory filepath))
    (let ((exit-code (call-process-shell-command cmd nil nil nil)))
      (when (file-exists-p output-file)
        (with-temp-buffer
          (insert-file-contents output-file)
          (let* ((data     (json-parse-buffer :object-type 'alist))
                 (findings '()))
            (maphash (lambda (fp file-findings)
                       (seq-doseq (f file-findings)
                         (push (list (alist-get 'line f 1)
                                     (format "[%s] %s: %s"
                                             (alist-get 'severity f "")
                                             (alist-get 'title f "")
                                             (alist-get 'detail f "")))
                               findings)))
                     data)
            (if findings
                (progn
                  (compilation-start
                   (format "echo '%d koda finding(s) found'"
                           (length findings))
                   'grep-mode)
                  (message "koda: %d finding(s)" (length findings)))
              (message "koda: No issues found"))))
        (delete-file output-file)))))

(defun koda-scan-secrets ()
  "Scan the current file for hardcoded secrets."
  (interactive)
  (let ((filepath (buffer-file-name)))
    (async-shell-command
     (format "%s secrets %s" koda-executable (shell-quote-argument filepath))
     "*koda secrets*")))

(defun koda-chat ()
  "Open an interactive koda chat session."
  (interactive)
  (let ((default-directory (or (project-root (project-current)) default-directory)))
    (term (format "%s chat %s" koda-executable default-directory))))

;; Keybindings
(global-set-key (kbd "C-c d r") 'koda-review-file)
(global-set-key (kbd "C-c d s") 'koda-scan-secrets)
(global-set-key (kbd "C-c d c") 'koda-chat)

(provide 'koda)
;;; koda.el ends here
